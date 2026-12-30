use crate::core::Emulator;
use crate::observe::ShadowMode;
use crate::os::env::HleResult;
use crate::os::procedure::SimProcedure;
use crate::os::vfs::VfsOpenAccess;
use anyhow::Result;
use fission_solver::SymExpr;

/// Upper bound on bytes scanned when building a symbolic return value for
/// string/compare HLE calls. Beyond this the call stays concrete rather than
/// inventing a large expression.
const SYMBOLIC_STRING_SCAN_LIMIT: u64 = 4096;

fn symbolic_shadow_mode(emu: &Emulator) -> bool {
    matches!(emu.shadow_mode(), ShadowMode::Symbolic)
}

fn concrete_guest_byte(emu: &Emulator, addr: u64) -> u8 {
    emu.state
        .read_space_readonly(emu.state.ram_space(), addr, 1)
        .map_or(0, |bytes| bytes[0])
}

fn resize_symbolic_bv(expr: SymExpr, width: u32) -> SymExpr {
    let width = width.max(1);
    let current = expr.get_bit_width();
    if current == width {
        expr
    } else if current < width {
        SymExpr::Concat(
            Box::new(SymExpr::new_const(0, width - current)),
            Box::new(expr),
        )
    } else {
        SymExpr::Extract {
            expr: Box::new(expr),
            lsb: 0,
            size: width,
        }
    }
}

pub(crate) fn write_symbolic_or_concrete_return(
    emu: &mut Emulator,
    concrete: u64,
    symbolic: Option<SymExpr>,
) -> Result<()> {
    match symbolic {
        Some(expr) => emu.write_return_val_symbolic(concrete, expr),
        None => emu.write_return_val(concrete),
    }
}

pub(crate) fn symbolic_compare(
    emu: &mut Emulator,
    a: u64,
    b: u64,
    limit: Option<u64>,
    stop_at_nul: bool,
) -> Option<SymExpr> {
    if !symbolic_shadow_mode(emu) {
        return None;
    }
    if limit.is_some_and(|n| n > SYMBOLIC_STRING_SCAN_LIMIT) {
        return None;
    }
    let max = limit.unwrap_or(SYMBOLIC_STRING_SCAN_LIMIT);
    if max == 0 {
        return None;
    }
    let mut pairs = Vec::new();
    let mut any_symbolic = false;
    let mut terminated = false;
    for i in 0..max {
        let addr_a = a.wrapping_add(i);
        let addr_b = b.wrapping_add(i);
        let ba = concrete_guest_byte(emu, addr_a);
        let bb = concrete_guest_byte(emu, addr_b);
        let sha = symbolic_shadow_mode(emu)
            .then(|| emu.state.get_shadow_memory(emu.state.ram_space(), addr_a))
            .flatten();
        let shb = symbolic_shadow_mode(emu)
            .then(|| emu.state.get_shadow_memory(emu.state.ram_space(), addr_b))
            .flatten();
        if sha.is_some() || shb.is_some() {
            any_symbolic = true;
        }
        pairs.push((ba, sha, bb, shb));
        if stop_at_nul && ba == 0 && bb == 0 {
            terminated = true;
            break;
        }
    }
    if stop_at_nul && limit.is_none() && !terminated {
        return None;
    }
    if !any_symbolic {
        return None;
    }
    let width = u32::from(emu.arch.pointer_size) * 8;
    let byte_expr = |concrete: u8, shadow: Option<u32>| -> SymExpr {
        shadow
            .and_then(|node| emu.solver.nodes().get(&node).cloned())
            .map(|expr| resize_symbolic_bv(expr, 8))
            .unwrap_or_else(|| SymExpr::new_const(u64::from(concrete), 8))
    };
    let mut result = SymExpr::new_const(0, width);
    for (ba, sha, bb, shb) in pairs.into_iter().rev() {
        let ea = byte_expr(ba, sha);
        let eb = byte_expr(bb, shb);
        let equal = SymExpr::new_eq(ea.clone(), eb.clone());
        let diff = SymExpr::new_sub(resize_symbolic_bv(ea, width), resize_symbolic_bv(eb, width));
        result = SymExpr::Ite {
            cond: Box::new(equal),
            t: Box::new(result),
            f: Box::new(diff),
        };
    }
    Some(result)
}

pub(crate) fn symbolic_strlen(emu: &mut Emulator, s: u64) -> Option<SymExpr> {
    if !symbolic_shadow_mode(emu) {
        return None;
    }
    let ram = emu.state.ram_space();
    let mut bytes = Vec::new();
    let mut any_symbolic = false;
    for i in 0..SYMBOLIC_STRING_SCAN_LIMIT {
        let addr = s.wrapping_add(i);
        let byte = concrete_guest_byte(emu, addr);
        let shadow = emu.state.get_shadow_memory(ram, addr);
        if byte == 0 {
            // If the terminator itself is symbolic the string may continue
            // past this byte; stay concrete instead of guessing a length.
            if shadow.is_some() {
                return None;
            }
            break;
        }
        if shadow.is_some() {
            any_symbolic = true;
        }
        bytes.push((byte, shadow));
        if i + 1 == SYMBOLIC_STRING_SCAN_LIMIT {
            return None;
        }
    }
    if !any_symbolic {
        return None;
    }
    let width = u32::from(emu.arch.pointer_size) * 8;
    let mut alive = SymExpr::new_const(1, 1);
    let mut length = SymExpr::new_const(0, width);
    for (byte, shadow) in bytes {
        let eb = shadow
            .and_then(|node| emu.solver.nodes().get(&node).cloned())
            .map(|expr| resize_symbolic_bv(expr, 8))
            .unwrap_or_else(|| SymExpr::new_const(u64::from(byte), 8));
        let nonzero = SymExpr::new_neq(eb, SymExpr::new_const(0, 8));
        alive = SymExpr::new_and(alive, nonzero);
        let one_if_alive = SymExpr::Ite {
            cond: Box::new(alive.clone()),
            t: Box::new(SymExpr::new_const(1, width)),
            f: Box::new(SymExpr::new_const(0, width)),
        };
        length = SymExpr::new_add(length, one_if_alive);
    }
    Some(length)
}

pub struct Malloc;
impl SimProcedure for Malloc {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let size = emu.read_arg(0).unwrap_or(0);
        // A request the heap cannot hold is NULL, not the end of the run.
        let ptr = emu.heap_alloc(size).unwrap_or(0);
        tracing::info!("SimProcedure: malloc(0x{:X}) -> 0x{:X}", size, ptr);
        emu.write_return_val(ptr)?;
        Ok(HleResult::Continue)
    }
}

pub struct Calloc;
impl SimProcedure for Calloc {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let nmemb = emu.read_arg(0).unwrap_or(0);
        let size = emu.read_arg(1).unwrap_or(0);
        // `nmemb * size` overflowing is NULL, as is a total the heap cannot
        // hold.
        let ptr = nmemb
            .checked_mul(size)
            .and_then(|total| emu.heap_alloc(total).ok())
            .unwrap_or(0);
        // heap_alloc already zeros the region.
        tracing::info!("SimProcedure: calloc({}, {}) -> 0x{:X}", nmemb, size, ptr);
        emu.write_return_val(ptr)?;
        Ok(HleResult::Continue)
    }
}

pub struct Free;
impl SimProcedure for Free {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let ptr = emu.read_arg(0).unwrap_or(0);
        // Bump allocator: free is a no-op (no reuse).
        tracing::info!("SimProcedure: free(0x{:X})", ptr);
        emu.write_return_val(0)?;
        Ok(HleResult::Continue)
    }
}

pub struct Strlen;
impl SimProcedure for Strlen {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let s = emu.read_arg(0).unwrap_or(0);
        let n = c_strlen(emu, s, 1 << 20);
        tracing::info!("SimProcedure: strlen(0x{:X}) -> {}", s, n);
        let symbolic = symbolic_strlen(emu, s);
        write_symbolic_or_concrete_return(emu, n, symbolic)?;
        Ok(HleResult::Continue)
    }
}

pub struct Strcmp;
impl SimProcedure for Strcmp {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let a = emu.read_arg(0).unwrap_or(0);
        let b = emu.read_arg(1).unwrap_or(0);
        let r = c_strcmp(emu, a, b, None);
        tracing::info!("SimProcedure: strcmp(0x{:X}, 0x{:X}) -> {}", a, b, r);
        let symbolic = symbolic_compare(emu, a, b, None, true);
        write_symbolic_or_concrete_return(emu, r as u64, symbolic)?;
        Ok(HleResult::Continue)
    }
}

pub struct Strncmp;
impl SimProcedure for Strncmp {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let a = emu.read_arg(0).unwrap_or(0);
        let b = emu.read_arg(1).unwrap_or(0);
        let n = emu.read_arg(2).unwrap_or(0);
        let r = c_strcmp(emu, a, b, Some(n as usize));
        tracing::info!(
            "SimProcedure: strncmp(0x{:X}, 0x{:X}, {}) -> {}",
            a,
            b,
            n,
            r
        );
        let symbolic = symbolic_compare(emu, a, b, Some(n), true);
        write_symbolic_or_concrete_return(emu, r as u64, symbolic)?;
        Ok(HleResult::Continue)
    }
}

/// `int memcmp(const void *a, const void *b, size_t n)`.
///
/// C11 7.24.4.1: the sign of the result is the sign of the difference
/// between the first pair of differing bytes, both read as `unsigned char`;
/// `n == 0` compares nothing and is 0. NUL bytes are data, not terminators.
///
/// Unreadable guest memory is an error rather than a guessed byte: a guessed
/// byte decides which branch the guest takes, and a verdict built on it is
/// not evidence of anything. Real libc faults there too.
pub struct Memcmp;
impl SimProcedure for Memcmp {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let a = emu.read_arg(0).unwrap_or(0);
        let b = emu.read_arg(1).unwrap_or(0);
        let n = emu.read_arg(2).unwrap_or(0);
        let r = c_memcmp(emu, a, b, n)?;
        tracing::info!("SimProcedure: memcmp(0x{:X}, 0x{:X}, {}) -> {}", a, b, n, r);
        let symbolic = symbolic_compare(emu, a, b, Some(n), false);
        write_symbolic_or_concrete_return(emu, r as u64, symbolic)?;
        Ok(HleResult::Continue)
    }
}

/// `char *strchr(const char *s, int c)`.
///
/// C11 7.24.5.2: `c` is converted to `char`, and the terminating NUL is part
/// of the string, so `strchr(s, 0)` is the address of the terminator. No
/// match is a null pointer.
pub struct Strchr;
impl SimProcedure for Strchr {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let s = emu.read_arg(0).unwrap_or(0);
        let c = emu.read_arg(1).unwrap_or(0) as u8;
        let r = c_strchr(emu, s, c)?;
        tracing::info!("SimProcedure: strchr(0x{:X}, {}) -> 0x{:X}", s, c, r);
        emu.write_return_val(r)?;
        Ok(HleResult::Continue)
    }
}

// Bound the work of one HLE dispatch. A larger valid guest request is
// unsupported, not a successful partial copy or fill.
const HLE_MEMORY_LIMIT: u64 = 1 << 20;

fn memory_operation_len(emu: &mut Emulator) -> Result<usize> {
    let len = emu.read_arg(2)?;
    anyhow::ensure!(
        len <= HLE_MEMORY_LIMIT,
        "memory HLE request of {len} bytes exceeds the {HLE_MEMORY_LIMIT}-byte budget"
    );
    Ok(len as usize)
}

pub struct Memcpy;
impl SimProcedure for Memcpy {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let dst = emu.read_arg(0)?;
        let src = emu.read_arg(1)?;
        let n = memory_operation_len(emu)?;
        if n > 0 {
            let ram = emu.state.ram_space();
            let data = emu.state.read_space(ram, src, n)?;
            copy_guest(emu, dst, src, &data)?;
        }
        tracing::info!("SimProcedure: memcpy(0x{:X}, 0x{:X}, {})", dst, src, n);
        emu.write_return_val(dst)?;
        Ok(HleResult::Continue)
    }
}

fn check_fortify_len(what: &str, len: u64, dstlen: u64) -> Result<()> {
    anyhow::ensure!(
        len <= dstlen,
        "{what}: buffer overflow detected ({len} bytes > dstlen {dstlen})"
    );
    Ok(())
}

/// `void *__memcpy_chk(void *dst, const void *src, size_t len, size_t dstlen)`.
pub struct MemcpyChk;
impl SimProcedure for MemcpyChk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let len = emu.read_arg(2)?;
        let dstlen = emu.read_arg(3)?;
        check_fortify_len("__memcpy_chk", len, dstlen)?;
        Memcpy.run(emu)
    }
}

pub struct Memmove;
impl SimProcedure for Memmove {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // Both concrete bytes and shadow are buffered before the write.
        Memcpy.run(emu)
    }
}

pub struct Memset;
impl SimProcedure for Memset {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let dst = emu.read_arg(0)?;
        let c = emu.read_arg(1)? as u8;
        let n = memory_operation_len(emu)?;
        if n > 0 {
            let fill = vec![c; n];
            // A concrete write clears the taint it overwrites.
            emu.hle_write(dst, &fill)?;
        }
        tracing::info!("SimProcedure: memset(0x{:X}, {}, {})", dst, c, n);
        emu.write_return_val(dst)?;
        Ok(HleResult::Continue)
    }
}

/// `void *__memset_chk(void *dst, int c, size_t len, size_t dstlen)`.
pub struct MemsetChk;
impl SimProcedure for MemsetChk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let len = emu.read_arg(2)?;
        let dstlen = emu.read_arg(3)?;
        check_fortify_len("__memset_chk", len, dstlen)?;
        Memset.run(emu)
    }
}

/// libc `mmap` — delegates to the shared canonical Linux `mmap` implementation
/// and translates errors to `MAP_FAILED` (`(void *)-1`).
pub struct Mmap;
impl SimProcedure for Mmap {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        use crate::os::linux::syscall::{MmapRequest, execute_mmap};
        // SysV: mmap(addr, length, prot, flags, fd, offset)
        let addr = emu.read_arg(0).unwrap_or(0);
        let length = emu.read_arg(1).unwrap_or(0);
        let prot = emu.read_arg(2).unwrap_or(0);
        let flags = emu.read_arg(3).unwrap_or(0);
        let fd = emu.read_arg(4).unwrap_or(u64::MAX) as i64;
        let offset_bytes = emu.read_arg(5).unwrap_or(0);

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
                tracing::info!(
                    "SimProcedure: mmap(0x{:X}, {}, prot=0x{:X}, flags=0x{:X}) -> 0x{:X}",
                    addr,
                    length,
                    prot,
                    flags,
                    base
                );
                emu.write_return_val(base)?;
            }
            Err(err) => {
                tracing::warn!(
                    "SimProcedure: mmap(0x{:X}, {}, prot=0x{:X}, flags=0x{:X}, fd={}) -> MAP_FAILED ({err:?})",
                    addr,
                    length,
                    prot,
                    flags,
                    fd
                );
                emu.write_return_val(u64::MAX)?;
            }
        }
        Ok(HleResult::Continue)
    }
}

pub struct Puts;
impl SimProcedure for Puts {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let addr = emu.read_arg(0).unwrap_or(0);
        let s = read_string(emu, addr)?;
        let mut output = s.as_bytes().to_vec();
        output.push(b'\n');
        emu.guest_stdout(&output);
        tracing::info!("SimProcedure: puts(\"{}\")", s);
        emu.write_return_val(s.len() as u64 + 1)?;
        Ok(HleResult::Continue)
    }
}

pub struct Printf;
impl SimProcedure for Printf {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let addr = emu.read_arg(0).unwrap_or(0);
        let fmt = read_string(emu, addr)?;
        let out = format_printf(emu, &fmt, 1)?;
        emu.guest_stdout(out.as_bytes());
        tracing::info!("SimProcedure: printf => {:?}", out);
        emu.write_return_val(out.len() as u64)?;
        Ok(HleResult::Continue)
    }
}

/// `int __printf_chk(int flag, const char *fmt, ...)`.
pub struct PrintfChk;
impl SimProcedure for PrintfChk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let _flag = emu.read_arg(0)?;
        let addr = emu.read_arg(1).unwrap_or(0);
        let fmt = read_string(emu, addr)?;
        let out = format_printf(emu, &fmt, 2)?;
        emu.guest_stdout(out.as_bytes());
        tracing::info!("SimProcedure: __printf_chk => {:?}", out);
        emu.write_return_val(out.len() as u64)?;
        Ok(HleResult::Continue)
    }
}

/// `int __sprintf_chk(char *dst, int flag, size_t dstlen, const char *fmt, ...)`.
pub struct SprintfChk;
impl SimProcedure for SprintfChk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let dst = emu.read_arg(0)?;
        let _flag = emu.read_arg(1)?;
        let dstlen = emu.read_arg(2)?;
        let fmt_addr = emu.read_arg(3)?;
        let fmt = read_string(emu, fmt_addr)?;
        let out = format_printf(emu, &fmt, 4)?;
        let mut bytes = out.as_bytes().to_vec();
        bytes.push(0);
        check_fortify_len("__sprintf_chk", bytes.len() as u64, dstlen)?;
        emu.hle_write(dst, &bytes)?;
        tracing::info!(
            "SimProcedure: __sprintf_chk(0x{:X}, \"{}\") -> {}",
            dst,
            fmt.escape_debug(),
            out.len()
        );
        emu.write_return_val(out.len() as u64)?;
        Ok(HleResult::Continue)
    }
}

fn run_snprintf(emu: &mut Emulator, name: &str, fmt_arg_idx: usize) -> Result<HleResult> {
    let buf = emu.read_arg(0).unwrap_or(0);
    let size = emu.read_arg(1).unwrap_or(0) as usize;
    let fmt_addr = emu.read_arg(fmt_arg_idx).unwrap_or(0);
    let fmt = read_string(emu, fmt_addr)?;
    let out = format_printf(emu, &fmt, fmt_arg_idx + 1)?;
    if size > 0 && buf != 0 {
        let mut bytes = out.as_bytes().to_vec();
        // C snprintf: write at most size-1 chars + NUL when size > 0.
        if bytes.len() >= size {
            bytes.truncate(size.saturating_sub(1));
        }
        bytes.push(0);
        let _ = emu.hle_write(buf, &bytes);
    }
    tracing::info!(
        "SimProcedure: {}(0x{:X}, {}, \"{}\") -> {}",
        name,
        buf,
        size,
        fmt.escape_debug(),
        out.len()
    );
    // Return would-be length (excluding NUL), like real snprintf.
    emu.write_return_val(out.len() as u64)?;
    Ok(HleResult::Continue)
}

/// `snprintf(buf, size, fmt, ...)` — writes formatted string into guest buffer.
pub struct Snprintf;
impl SimProcedure for Snprintf {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        run_snprintf(emu, "snprintf", 2)
    }
}

/// `__snprintf_chk(buf, maxlen, flag, slen, fmt, ...)` — glibc fortified
/// `snprintf`, where `flag` and `slen` precede `fmt`.
pub struct SnprintfChk;
impl SimProcedure for SnprintfChk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        run_snprintf(emu, "__snprintf_chk", 4)
    }
}

/// libc `stat` / `__xstat` style: write a synthetic TargetStat for known VFS paths.
///
/// `stat(path, buf)` and glibc's `__xstat(ver, path, buf)` differ by a
/// leading version argument. One handler served both as `(path, buf)`, so
/// for `__xstat` the version was read as the path and **the structure was
/// written over the path string**.
pub(super) enum Stat {
    Plain,
    Versioned,
    Versioned64,
}
impl SimProcedure for Stat {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        use crate::os::linux::abi::{LibcStatCall, StatLayout, TargetStat};
        let (path_arg, call) = match self {
            Self::Plain => {
                let glibc = emu
                    .binary
                    .inner()
                    .symbol_version_names
                    .get("stat")
                    .is_some_and(|version| version.starts_with("GLIBC_"));
                (0, LibcStatCall::Stat { glibc })
            }
            Self::Versioned => (
                1,
                LibcStatCall::Xstat {
                    version: emu.read_arg(0)?,
                },
            ),
            Self::Versioned64 => (1, LibcStatCall::Xstat64),
        };
        let Some(layout) = StatLayout::for_libc(&emu.arch, call) else {
            emu.write_return_val(u64::MAX)?;
            return Ok(HleResult::Continue);
        };
        let path = emu.read_arg(path_arg).unwrap_or(0);
        let statbuf = emu.read_arg(path_arg + 1).unwrap_or(0);
        let name = read_string(emu, path).unwrap_or_default();
        if let Some(errno) = path_error(name.as_bytes()) {
            emu.set_errno(errno)?;
            emu.write_return_val(u64::MAX)?;
            return Ok(HleResult::Continue);
        }
        let mut st = TargetStat::default();
        if let Some(content) = emu.vfs.path_seeds.get(&name).cloned().or_else(|| {
            // basename lookup
            std::path::Path::new(&name)
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|b| emu.vfs.path_seeds.get(b).cloned())
        }) {
            st.st_size = content.len() as i64;
            st.st_mode = 0x81B4; // regular 0644
            st.st_nlink = 1;
            st.st_blksize = 4096;
            st.st_blocks = (content.len() as i64 + 511) / 512;
        } else if emu.vfs.path_known(&name) {
            // Known to the host only (HostFiles::Allow): size is not read.
            st.st_mode = 0x81B4;
            st.st_nlink = 1;
            st.st_blksize = 4096;
        } else if emu.vfs.dir_entries(&name).is_some() {
            st.st_mode = 0x41ED; // directory, 0755
            st.st_nlink = 2;
            st.st_blksize = 4096;
        } else {
            tracing::info!("SimProcedure: stat(\"{}\") -> -1 (ENOENT)", name);
            return fail(emu, ENOENT);
        }
        let bytes = st.to_bytes(layout, emu.state.spaces_layout.big_endian);
        let _ = emu.hle_write(statbuf, &bytes);
        tracing::info!("SimProcedure: stat(\"{}\") -> 0", name);
        emu.write_return_val(0)?;
        Ok(HleResult::Continue)
    }
}

const ENOENT: i32 = 2;
const EBADF: i32 = 9;
const ENOTDIR: i32 = 20;
const ENOSYS: i32 = 38;
const ENAMETOOLONG: i32 = 36;
const NAME_MAX: usize = 255;
const PATH_MAX: usize = 4096;

/// `ENAMETOOLONG` when `path` is `PATH_MAX` bytes or more (the terminator
/// must fit) or any `/`-separated component exceeds `NAME_MAX`; otherwise
/// `None`. Every path-taking stub asks this first (path_resolution(7)).
pub(super) fn path_error(path: &[u8]) -> Option<i32> {
    if path.len() >= PATH_MAX || path.split(|&b| b == b'/').any(|c| c.len() > NAME_MAX) {
        Some(ENAMETOOLONG)
    } else {
        None
    }
}

/// Read the path argument `arg`. A path `path_error` rejects sets errno,
/// returns -1 to the guest and yields `None`.
fn read_path_arg(emu: &mut Emulator, arg: usize) -> Result<Option<String>> {
    let addr = emu.read_arg(arg)?;
    let name = read_string(emu, addr)?;
    if let Some(errno) = path_error(name.as_bytes()) {
        emu.set_errno(errno)?;
        emu.write_return_val(u64::MAX)?;
        return Ok(None);
    }
    Ok(Some(name))
}

pub(crate) fn fail(emu: &mut Emulator, errno: i32) -> Result<HleResult> {
    emu.set_errno(errno)?;
    emu.write_return_val(u64::MAX)?;
    Ok(HleResult::Continue)
}

/// `int unlink(const char *path)`: removes a seeded or aliased file from the
/// guest namespace. A file that exists only on the host is not the guest's to
/// delete (`EACCES`); host files are never touched.
pub struct Unlink;
impl SimProcedure for Unlink {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let Some(name) = read_path_arg(emu, 0)? else {
            return Ok(HleResult::Continue);
        };
        match emu.vfs.unlink(&name) {
            Ok(()) => {
                tracing::info!("SimProcedure: unlink(\"{name}\") -> 0");
                emu.write_return_val(0)?;
                Ok(HleResult::Continue)
            }
            Err(errno) => fail(emu, errno),
        }
    }
}

/// `utime`/`utimes`/`chmod`/`chown`/`lchown`: the VFS keeps no timestamps,
/// modes or owners, so on a known path the call succeeds without effect and
/// on an unknown one it fails with `ENOENT`.
pub struct MetadataNoop;
impl SimProcedure for MetadataNoop {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let Some(name) = read_path_arg(emu, 0)? else {
            return Ok(HleResult::Continue);
        };
        if !emu.vfs.path_known(&name) && emu.vfs.dir_entries(&name).is_none() {
            return fail(emu, ENOENT);
        }
        emu.write_return_val(0)?;
        Ok(HleResult::Continue)
    }
}

/// `struct dirent` as glibc lays it out on x86-64.
const DIRENT_SIZE: u64 = 280;
const DT_DIR: u8 = 4;
const DT_REG: u8 = 8;
/// `DIR*` handle: `[next index u64][entry count u64]` then `count` dirents.
const DIR_HEADER: u64 = 16;

/// `DIR *opendir(const char *path)`. The VFS has no directory objects: a
/// directory exists when `path` is `.` or `/` or is a prefix of a seeded
/// path, and its entries are the direct children of that prefix. The handle
/// and its entries live in guest heap memory, so they follow state restores.
pub struct Opendir;
impl SimProcedure for Opendir {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let addr = emu.read_arg(0)?;
        let name = read_string(emu, addr)?;
        let null = |emu: &mut Emulator, errno: i32| -> Result<HleResult> {
            emu.set_errno(errno)?;
            emu.write_return_val(0)?;
            Ok(HleResult::Continue)
        };
        if let Some(errno) = path_error(name.as_bytes()) {
            return null(emu, errno);
        }
        if emu.arch.pointer_size != 8 {
            // Only the x86-64 `struct dirent` layout is modelled.
            return null(emu, ENOSYS);
        }
        let Some(entries) = emu.vfs.dir_entries(&name) else {
            let errno = if emu.vfs.path_known(&name) {
                ENOTDIR
            } else {
                ENOENT
            };
            return null(emu, errno);
        };
        let big = emu.state.spaces_layout.big_endian;
        let word = |v: u64| crate::pcode::state::encode_u64(v, 8, big);
        let handle = emu.heap_alloc(DIR_HEADER + entries.len() as u64 * DIRENT_SIZE)?;
        let mut image = Vec::new();
        image.extend_from_slice(&word(0)[..8]);
        image.extend_from_slice(&word(entries.len() as u64)[..8]);
        for (i, (entry, is_dir)) in entries.iter().enumerate() {
            let mut rec = vec![0u8; DIRENT_SIZE as usize];
            rec[0..8].copy_from_slice(&word(i as u64 + 1)[..8]); // d_ino
            rec[8..16].copy_from_slice(&word(i as u64 + 1)[..8]); // d_off
            let reclen = crate::pcode::state::encode_u64(DIRENT_SIZE, 2, big);
            rec[16..18].copy_from_slice(&reclen[..2]);
            rec[18] = if *is_dir { DT_DIR } else { DT_REG };
            let bytes = entry.as_bytes();
            let n = bytes.len().min(NAME_MAX);
            rec[19..19 + n].copy_from_slice(&bytes[..n]);
            image.extend_from_slice(&rec);
        }
        write_guest(emu, handle, &image)?;
        tracing::info!("SimProcedure: opendir(\"{name}\") -> 0x{handle:X}");
        emu.write_return_val(handle)?;
        Ok(HleResult::Continue)
    }
}

/// `struct dirent *readdir(DIR *dirp)`: the next entry, or NULL (errno
/// untouched) at the end of the directory.
pub struct Readdir;
impl SimProcedure for Readdir {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let dirp = emu.read_arg(0)?;
        if dirp == 0 {
            emu.set_errno(EBADF)?;
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        let big = emu.state.spaces_layout.big_endian;
        let ram = emu.state.ram_space();
        let header = emu.state.read_space(ram, dirp, 16)?;
        let pos = crate::pcode::state::decode_u64(&header[0..8], big);
        let count = crate::pcode::state::decode_u64(&header[8..16], big);
        if pos >= count {
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        let next = crate::pcode::state::encode_u64(pos + 1, 8, big);
        write_guest(emu, dirp, &next[..8])?;
        emu.write_return_val(dirp + DIR_HEADER + pos * DIRENT_SIZE)?;
        Ok(HleResult::Continue)
    }
}

/// `int closedir(DIR *dirp)`. The bump heap never reuses memory, so there is
/// nothing to release.
pub struct Closedir;
impl SimProcedure for Closedir {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        if emu.read_arg(0)? == 0 {
            return fail(emu, EBADF);
        }
        emu.write_return_val(0)?;
        Ok(HleResult::Continue)
    }
}

/// libc `open(path, flags, mode)`, backed by the same guest VFS as `open(2)`.
pub struct Open;
impl SimProcedure for Open {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let path = emu.read_arg(0)?;
        let flags = emu.read_arg(1)?;
        let name = read_string(emu, path)?;
        if let Some(errno) = path_error(name.as_bytes()) {
            emu.set_errno(errno)?;
            emu.write_return_val(u64::MAX)?;
            return Ok(HleResult::Continue);
        }
        const O_CREAT: u64 = 0o100;
        if flags & O_CREAT == 0 && !emu.vfs.path_known(&name) {
            tracing::info!(
                "SimProcedure: open(\"{}\", flags=0x{:X}) -> -1 (ENOENT)",
                name,
                flags
            );
            emu.set_errno(ENOENT)?;
            emu.write_return_val(u64::MAX)?;
            return Ok(HleResult::Continue);
        }
        let fd = emu.vfs.open_with_access(
            &name,
            Vec::new(),
            VfsOpenAccess::from_linux_open_flags(flags),
        );
        tracing::info!(
            "SimProcedure: open(\"{}\", flags=0x{:X}) -> {}",
            name,
            flags,
            fd
        );
        emu.write_return_val(fd)?;
        Ok(HleResult::Continue)
    }
}

/// libc `close(fd)`, releasing the descriptor from the guest VFS.
pub struct Close;
impl SimProcedure for Close {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = emu.read_arg(0)?;
        let result = if emu.vfs.close(fd).is_ok() {
            0
        } else {
            u64::MAX
        };
        tracing::info!("SimProcedure: close({fd}) -> {}", result as i64);
        emu.write_return_val(result)?;
        Ok(HleResult::Continue)
    }
}

/// libc `fstat` / `fstat64` over an open guest VFS descriptor.
pub(super) enum Fstat {
    Plain,
    LargeFile,
    Versioned,
    Versioned64,
}
impl SimProcedure for Fstat {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        use crate::os::linux::abi::{LibcStatCall, StatLayout, TargetStat};

        let (fd_arg, statbuf_arg, call) = match self {
            Self::Plain => {
                let glibc = emu
                    .binary
                    .inner()
                    .symbol_version_names
                    .get("fstat")
                    .is_some_and(|version| version.starts_with("GLIBC_"));
                (0, 1, LibcStatCall::Fstat { glibc })
            }
            Self::LargeFile => (0, 1, LibcStatCall::Fstat64),
            Self::Versioned => (
                1,
                2,
                LibcStatCall::Xstat {
                    version: emu.read_arg(0)?,
                },
            ),
            Self::Versioned64 => (1, 2, LibcStatCall::Xstat64),
        };
        let fd = emu.read_arg(fd_arg)?;
        let statbuf = emu.read_arg(statbuf_arg)?;
        let Some(layout) = StatLayout::for_libc(&emu.arch, call) else {
            emu.write_return_val(u64::MAX)?;
            return Ok(HleResult::Continue);
        };
        let Some(file) = emu.vfs.files.get(&fd) else {
            emu.write_return_val(u64::MAX)?;
            return Ok(HleResult::Continue);
        };

        let mut stat = TargetStat::default();
        if fd <= 2 {
            stat.st_mode = 0x2180; // stdio character stream
        } else {
            let size = file.content.len();
            stat.st_size = size as i64;
            stat.st_mode = 0x81B4; // regular file, 0644
            stat.st_nlink = 1;
            stat.st_blksize = 4096;
            stat.st_blocks = size.div_ceil(512) as i64;
        }
        let bytes = stat.to_bytes(layout, emu.state.spaces_layout.big_endian);
        emu.hle_write(statbuf, &bytes)?;
        tracing::info!("SimProcedure: fstat({fd}, 0x{statbuf:X}) -> 0");
        emu.write_return_val(0)?;
        Ok(HleResult::Continue)
    }
}

/// libc `lseek(fd, offset, whence)` over the guest VFS cursor.
pub struct Lseek;
fn libc_lseek_offset(raw: u64, pointer_size: u8) -> i64 {
    if pointer_size == 4 {
        raw as u32 as i32 as i64
    } else {
        raw as i64
    }
}

impl SimProcedure for Lseek {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = emu.read_arg(0)?;
        let offset = libc_lseek_offset(emu.read_arg(1)?, emu.arch.pointer_size);
        let whence = emu.read_arg(2)?;
        let result = if let Some(file) = emu.vfs.files.get_mut(&fd) {
            if let Some(position) =
                super::syscall::lseek_target(file.cursor, file.content.len(), offset, whence)
            {
                file.seek(position);
                position as u64
            } else {
                u64::MAX
            }
        } else {
            u64::MAX
        };
        tracing::info!(
            "SimProcedure: lseek({fd}, {offset}, {whence}) -> {}",
            result as i64
        );
        emu.write_return_val(result)?;
        Ok(HleResult::Continue)
    }
}

pub struct Read;
impl SimProcedure for Read {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = emu.read_arg(0).unwrap_or(0);
        let buf = emu.read_arg(1).unwrap_or(0);
        let count = emu.read_arg(2).unwrap_or(0);

        let result = crate::os::linux::syscall::read_to_guest(emu, fd, buf, count);
        if result > 0 && matches!(emu.shadow_mode(), crate::observe::ShadowMode::Taint) {
            emu.taint_range(buf, (result as u64).min(1 << 20), "read");
        }
        tracing::info!("SimProcedure: read({fd}, 0x{buf:X}, {count}) -> {result}");
        emu.write_return_val(if result < 0 { u64::MAX } else { result as u64 })?;
        Ok(HleResult::Continue)
    }
}

pub struct Write;
impl SimProcedure for Write {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = emu.read_arg(0).unwrap_or(0);
        let buf = emu.read_arg(1).unwrap_or(0);
        let count = emu.read_arg(2).unwrap_or(0);

        // The same transfer the `write` syscall makes, for every descriptor:
        // this wrote only to the standard streams, claimed `count` for any
        // other without storing a byte, and read `count` bytes of guest
        // memory into one host buffer whatever `count` was.
        let result = crate::os::linux::syscall::write_from_guest(emu, fd, buf, count);
        tracing::info!("SimProcedure: write({fd}, 0x{buf:X}, {count}) -> {result}");
        // libc reports failure as -1 (and `errno`, which is not modelled).
        emu.write_return_val(if result < 0 { u64::MAX } else { result as u64 })?;
        Ok(HleResult::Continue)
    }
}

pub struct Exit;
impl SimProcedure for Exit {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        // POSIX exit status is 8 bits (`WEXITSTATUS`/shell `$?`) -- the
        // kernel itself only keeps `status & 0xff`. `main`'s `int` return
        // narrows to `u32` further up the call chain, so an out-of-range or
        // negative value (`return -1;`, this session's own `check()`
        // reproduction) would otherwise surface as e.g. `4294967295` instead
        // of the `255` every POSIX tool and human actually expects.
        let code = (emu.read_arg(0).unwrap_or(0) as u32) & 0xFF;
        tracing::info!("SimProcedure: exit({}). Emulation finished.", code);
        Ok(HleResult::Halt(code))
    }
}

/// musl/glibc `__libc_start_main` — transfer control to `main` without ld.so.
///
/// ABI (SysV x86-64, musl crt1): `rdi=main, rsi=argc, rdx=argv`.
/// Replaces the CALL return slot with a synthetic exit stub so `main`'s `ret`
/// becomes a clean process halt (exit code in RAX).
pub struct LibcStartMain;
impl SimProcedure for LibcStartMain {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let main_fn = emu.read_arg(0).unwrap_or(0);
        let argc = emu.read_arg(1).unwrap_or(1);
        let argv = emu.read_arg(2).unwrap_or(0);
        tracing::info!(
            "SimProcedure: __libc_start_main(main=0x{:X}, argc={}, argv=0x{:X})",
            main_fn,
            argc,
            argv
        );
        if main_fn == 0 {
            tracing::warn!("__libc_start_main: null main — halting");
            return Ok(HleResult::Halt(1));
        }
        initialize_hle_runtime_guards(emu)?;
        // CALL __libc_start_main already pushed a return address; rewrite it to
        // our post-main exit stub so main's ret is a clean process halt.
        let is_64bit = emu.binary.inner().is_64bit;
        let stub = if is_64bit {
            super::POST_MAIN_EXIT_STUB
        } else {
            super::POST_MAIN_EXIT_STUB_32
        };
        // main(int argc, char **argv), entered the way this guest calls a
        // function and returning to the stub. This named x86-64's `RDI` and
        // `RSI` and put the return address on the stack whatever the guest
        // was -- so an i386 `main` read its arguments from the stack slots
        // `__libc_start_main`'s own had been in, and an ARM or AArch64 one
        // got `main`'s address as `argc` and returned through a link register
        // nobody had set.
        emu.set_call_frame(&[argc, argv], stub)?;
        Ok(HleResult::JumpTo(main_fn))
    }
}

/// Supply the runtime guard state that libc startup would have installed when
/// the HLE GOT path bypasses it. Static CRTs and real interpreters own their
/// initialization. An existing guest thread pointer is never overwritten.
fn initialize_hle_runtime_guards(emu: &mut Emulator) -> Result<()> {
    use super::abi::RuntimeGuardLayout;
    use super::dynlink::DynlinkMode;
    use super::image_info::at;
    let Some(info) = emu.image_info.as_ref() else {
        return Ok(());
    };
    if info.dynlink.mode != DynlinkMode::HleGot {
        return Ok(());
    }
    let (auxv_address, auxv_len) = (info.auxv, info.auxv_len);
    let Some(layout) = RuntimeGuardLayout::for_arch(&emu.arch) else {
        return Ok(());
    };
    if emu.fs_base != 0 || emu.read_register_u64(layout.thread_pointer_register)? != 0 {
        return Ok(());
    }
    // Use the bytes actually exposed to this guest, with checked bounds. A
    // missing/unreadable source is an initialization failure, not a zero guard.
    anyhow::ensure!(
        auxv_len > 0 && auxv_len <= 4096 && auxv_len % 16 == 0,
        "invalid HLE runtime-guard auxiliary vector"
    );
    let ram = emu.state.ram_space();
    let auxv = emu.state.read_space(ram, auxv_address, auxv_len as usize)?;
    let mut random_address = None;
    for pair in auxv.chunks_exact(16) {
        let key = super::guest_load(emu, &pair[..8]);
        if key == at::NULL {
            break;
        }
        if key == at::RANDOM {
            random_address = Some(super::guest_load(emu, &pair[8..]));
            break;
        }
    }
    let random_address =
        random_address.ok_or_else(|| anyhow::anyhow!("HLE startup needs AT_RANDOM"))?;
    let mut random = emu.state.read_space(ram, random_address, 16)?;
    // The LP64 little-endian glibc stack guard has a zero terminator byte.
    random[0] = 0;
    let thread_pointer = emu.heap_alloc(layout.header_size)?;
    for offset in layout.self_offsets {
        let bytes = super::guest_bytes(emu, thread_pointer, 8);
        emu.state
            .write_ram_unwatched(thread_pointer + offset, &bytes)?;
    }
    emu.state
        .write_ram_unwatched(thread_pointer + layout.stack_guard_offset, &random[..8])?;
    emu.state
        .write_ram_unwatched(thread_pointer + layout.pointer_guard_offset, &random[8..])?;
    emu.set_fs_base(thread_pointer);
    tracing::debug!(
        "Linux HLE runtime guards installed at 0x{thread_pointer:X}; module TLS is not modeled"
    );
    Ok(())
}

/// A stack-protector failure cannot return. Model its process termination using
/// the conventional SIGABRT shell status; this does not deliver a guest signal
/// or execute signal handlers.
pub struct StackChkFail;
impl SimProcedure for StackChkFail {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.guest_write(2, b"*** stack smashing detected ***: terminated\n")?;
        Ok(HleResult::Halt(134))
    }
}

/// No-op CRT helpers commonly present in dynamic musl/glibc binaries.
pub struct NopOk;
impl SimProcedure for NopOk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.write_return_val(0)?;
        Ok(HleResult::Continue)
    }
}

/// Helper to read a concrete C string from the emulator's RAM.
pub fn read_string(emu: &mut Emulator, addr: u64) -> Result<String> {
    let mut bytes = Vec::new();
    let mut cur = addr;
    loop {
        let b = emu
            .state
            .read_space(emu.state.ram_space(), cur, 1)
            .unwrap_or(vec![0])[0];
        if b == 0 {
            break;
        }
        bytes.push(b);
        cur += 1;
        if bytes.len() > 4096 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn c_strlen(emu: &mut Emulator, s: u64, max: usize) -> u64 {
    let mut n = 0u64;
    let mut cur = s;
    while (n as usize) < max {
        let b = emu
            .state
            .read_space(emu.state.ram_space(), cur, 1)
            .unwrap_or_else(|_| vec![0])[0];
        if b == 0 {
            break;
        }
        n += 1;
        cur += 1;
    }
    n
}

/// C strcmp/strncmp: returns negative/0/positive as i64 (sign-extended for RAX).
fn c_strcmp(emu: &mut Emulator, a: u64, b: u64, limit: Option<usize>) -> i64 {
    let max = limit.unwrap_or(1 << 20).min(1 << 20);
    for i in 0..max {
        let ba = emu
            .state
            .read_space(emu.state.ram_space(), a + i as u64, 1)
            .unwrap_or_else(|_| vec![0])[0];
        let bb = emu
            .state
            .read_space(emu.state.ram_space(), b + i as u64, 1)
            .unwrap_or_else(|_| vec![0])[0];
        if ba != bb {
            return ba as i64 - bb as i64;
        }
        if ba == 0 {
            return 0;
        }
    }
    0
}

/// Longest scan `strchr` makes before it gives up on finding a terminator;
/// the same bound `strlen` uses.
const STRING_SCAN_LIMIT: u64 = 1 << 20;

fn guest_byte(emu: &mut Emulator, addr: u64, what: &str) -> Result<u8> {
    emu.state
        .read_space(emu.state.ram_space(), addr, 1)
        .map(|bytes| bytes[0])
        .map_err(|error| {
            anyhow::anyhow!("{what}: guest memory at 0x{addr:X} is unreadable: {error}")
        })
}

/// C memcmp: sign of the first differing byte as `unsigned char`, 0 when
/// `n == 0` or the ranges are equal. Returned as i64 (sign-extended for the
/// return register).
fn c_memcmp(emu: &mut Emulator, a: u64, b: u64, n: u64) -> Result<i64> {
    for i in 0..n {
        let ba = guest_byte(emu, a.wrapping_add(i), "memcmp")?;
        let bb = guest_byte(emu, b.wrapping_add(i), "memcmp")?;
        if ba != bb {
            return Ok(ba as i64 - bb as i64);
        }
    }
    Ok(0)
}

/// C strchr: address of the first `c` in `s`, the terminator included; 0
/// when `s` ends first.
fn c_strchr(emu: &mut Emulator, s: u64, c: u8) -> Result<u64> {
    for i in 0..STRING_SCAN_LIMIT {
        let at = s.wrapping_add(i);
        let byte = guest_byte(emu, at, "strchr")?;
        if byte == c {
            return Ok(at);
        }
        if byte == 0 {
            return Ok(0);
        }
    }
    anyhow::bail!("strchr: no terminator within {STRING_SCAN_LIMIT} bytes of 0x{s:X}")
}

/// Read a NUL-terminated string (terminator excluded) with the same bound
/// `strlen` uses; an unreadable byte or a missing terminator is an error.
fn read_c_bytes(emu: &mut Emulator, s: u64, what: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    for i in 0..STRING_SCAN_LIMIT {
        let byte = guest_byte(emu, s.wrapping_add(i), what)?;
        if byte == 0 {
            return Ok(bytes);
        }
        bytes.push(byte);
    }
    anyhow::bail!("{what}: no terminator within {STRING_SCAN_LIMIT} bytes of 0x{s:X}")
}

fn write_guest(emu: &mut Emulator, at: u64, bytes: &[u8]) -> Result<()> {
    emu.hle_write(at, bytes)
}

/// Store `data`, read from `src`, at `dst`, carrying the source's shadow
/// with it byte for byte, as a copy the guest made itself would.
///
/// The shadow is read before the write: `memmove` ranges may overlap. The
/// concrete write clears the destination's shadow, then the copied nodes go
/// in, so untainted source bytes leave untainted destination bytes.
fn copy_guest(emu: &mut Emulator, dst: u64, src: u64, data: &[u8]) -> Result<()> {
    let ram = emu.state.ram_space();
    let shadow: Vec<_> = (0..data.len())
        .filter_map(|i| {
            emu.state
                .get_shadow_memory(ram, src.wrapping_add(i as u64))
                .map(|node| (i, node))
        })
        .collect();
    emu.hle_write(dst, data)?;
    for (i, node) in shadow {
        emu.state
            .set_shadow_memory(ram, dst.wrapping_add(i as u64), node);
    }
    Ok(())
}

/// `char *strcpy(char *dest, const char *src)`: copies `src` through its
/// terminator and returns `dest`.
pub struct Strcpy;
impl SimProcedure for Strcpy {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let dest = emu.read_arg(0)?;
        let src = emu.read_arg(1)?;
        let mut bytes = read_c_bytes(emu, src, "strcpy")?;
        bytes.push(0);
        copy_guest(emu, dest, src, &bytes)?;
        tracing::info!("SimProcedure: strcpy(0x{:X}, 0x{:X})", dest, src);
        emu.write_return_val(dest)?;
        Ok(HleResult::Continue)
    }
}

/// `char *__strcpy_chk(char *dest, const char *src, size_t dstlen)`.
pub struct StrcpyChk;
impl SimProcedure for StrcpyChk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let dest = emu.read_arg(0)?;
        let src = emu.read_arg(1)?;
        let dstlen = emu.read_arg(2)?;
        let mut bytes = read_c_bytes(emu, src, "__strcpy_chk")?;
        bytes.push(0);
        check_fortify_len("__strcpy_chk", bytes.len() as u64, dstlen)?;
        copy_guest(emu, dest, src, &bytes)?;
        tracing::info!("SimProcedure: __strcpy_chk(0x{:X}, 0x{:X})", dest, src);
        emu.write_return_val(dest)?;
        Ok(HleResult::Continue)
    }
}

/// `char *__strncpy_chk(char *dest, const char *src, size_t len, size_t dstlen)`.
pub struct StrncpyChk;
impl SimProcedure for StrncpyChk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let dest = emu.read_arg(0)?;
        let src = emu.read_arg(1)?;
        let len = emu.read_arg(2)?;
        let dstlen = emu.read_arg(3)?;
        check_fortify_len("__strncpy_chk", len, dstlen)?;
        anyhow::ensure!(
            len <= HLE_MEMORY_LIMIT,
            "__strncpy_chk request of {len} bytes exceeds the {HLE_MEMORY_LIMIT}-byte budget"
        );
        let n = len as usize;
        if n > 0 {
            let ram = emu.state.ram_space();
            let mut out = vec![0u8; n];
            for (i, slot) in out.iter_mut().enumerate() {
                let b = emu.state.read_space(ram, src.wrapping_add(i as u64), 1)?;
                if b[0] == 0 {
                    break;
                }
                *slot = b[0];
            }
            emu.hle_write(dest, &out)?;
        }
        tracing::info!(
            "SimProcedure: __strncpy_chk(0x{:X}, 0x{:X}, {})",
            dest,
            src,
            n
        );
        emu.write_return_val(dest)?;
        Ok(HleResult::Continue)
    }
}

/// `char *strcat(char *dest, const char *src)`: appends `src` (and its
/// terminator) at the end of `dest` and returns `dest`.
pub struct Strcat;
impl SimProcedure for Strcat {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let dest = emu.read_arg(0)?;
        let src = emu.read_arg(1)?;
        let tail = dest.wrapping_add(read_c_bytes(emu, dest, "strcat")?.len() as u64);
        let mut bytes = read_c_bytes(emu, src, "strcat")?;
        bytes.push(0);
        copy_guest(emu, tail, src, &bytes)?;
        tracing::info!("SimProcedure: strcat(0x{:X}, 0x{:X})", dest, src);
        emu.write_return_val(dest)?;
        Ok(HleResult::Continue)
    }
}

/// `char *__strcat_chk(char *dest, const char *src, size_t dstlen)`.
pub struct StrcatChk;
impl SimProcedure for StrcatChk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let dest = emu.read_arg(0)?;
        let src = emu.read_arg(1)?;
        let dstlen = emu.read_arg(2)?;
        let dest_len = read_c_bytes(emu, dest, "__strcat_chk")?.len() as u64;
        let mut bytes = read_c_bytes(emu, src, "__strcat_chk")?;
        bytes.push(0);
        let needed = dest_len.saturating_add(bytes.len() as u64);
        check_fortify_len("__strcat_chk", needed, dstlen)?;
        copy_guest(emu, dest.wrapping_add(dest_len), src, &bytes)?;
        tracing::info!("SimProcedure: __strcat_chk(0x{:X}, 0x{:X})", dest, src);
        emu.write_return_val(dest)?;
        Ok(HleResult::Continue)
    }
}

/// `char *rindex(const char *s, int c)` (also `strrchr`): the last `c` in
/// `s`, the terminator included; 0 when absent. `c` is converted to `char`.
pub struct Rindex;
impl SimProcedure for Rindex {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let s = emu.read_arg(0)?;
        let c = emu.read_arg(1)? as u8;
        let bytes = read_c_bytes(emu, s, "rindex")?;
        let found = if c == 0 {
            Some(bytes.len())
        } else {
            bytes.iter().rposition(|&b| b == c)
        };
        let r = found.map_or(0, |i| s.wrapping_add(i as u64));
        tracing::info!("SimProcedure: rindex(0x{:X}, {}) -> 0x{:X}", s, c, r);
        emu.write_return_val(r)?;
        Ok(HleResult::Continue)
    }
}

const EINVAL: i32 = 22;
const ERANGE: i32 = 34;
const ENOTTY: i32 = 25;

/// `long strtol(const char *nptr, char **endptr, int base)`: C11 7.22.1.4.
/// `long` is as wide as a guest pointer (LP64 and ILP32 alike); an
/// out-of-range value clamps to `LONG_MIN`/`LONG_MAX` and sets `ERANGE`.
pub struct Strtol;
impl SimProcedure for Strtol {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let nptr = emu.read_arg(0)?;
        let endptr = emu.read_arg(1)?;
        let radix = emu.read_arg(2)? as u32 as i32;
        let bits = u32::from(emu.arch.pointer_size) * 8;
        let bytes = read_c_bytes(emu, nptr, "strtol")?;

        let (value, consumed) = if radix == 1 || !(0..=36).contains(&radix) {
            emu.set_errno(EINVAL)?;
            (0i64, 0usize)
        } else {
            let (value, consumed, overflow) = parse_strtol(&bytes, radix as u32, bits);
            if overflow {
                emu.set_errno(ERANGE)?;
            }
            (value, consumed)
        };

        if endptr != 0 {
            let big = emu.state.spaces_layout.big_endian;
            let size = usize::from(emu.arch.pointer_size);
            let end =
                crate::pcode::state::encode_u64(nptr.wrapping_add(consumed as u64), size, big);
            write_guest(emu, endptr, &end[..size])?;
        }
        tracing::info!(
            "SimProcedure: strtol(0x{:X}, base {}) -> {}",
            nptr,
            radix,
            value
        );
        emu.write_return_val(value as u64)?;
        Ok(HleResult::Continue)
    }
}

/// `int atoi(const char *nptr)` — converts base-10 prefix to `int`.
pub struct Atoi;
impl SimProcedure for Atoi {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let nptr = emu.read_arg(0)?;
        let bytes = read_c_bytes(emu, nptr, "atoi")?;
        let (value, _, _) = parse_strtol(&bytes, 10, 32);
        emu.write_return_val((value as i32) as i64 as u64)?;
        Ok(HleResult::Continue)
    }
}

/// Returns `(value, bytes consumed, overflowed)`. Nothing consumed means no
/// conversion was performed (the caller's `endptr` is `nptr`).
fn parse_strtol(text: &[u8], radix: u32, bits: u32) -> (i64, usize, bool) {
    let mut i = 0;
    while i < text.len() && matches!(text[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let negative = match text.get(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let has_hex_prefix = text.get(i) == Some(&b'0')
        && matches!(text.get(i + 1), Some(b'x' | b'X'))
        && text.get(i + 2).is_some_and(u8::is_ascii_hexdigit);
    let radix = match radix {
        0 if has_hex_prefix => 16,
        0 if text.get(i) == Some(&b'0') => 8,
        0 => 10,
        r => r,
    };
    if radix == 16 && has_hex_prefix {
        i += 2;
    }

    let max_positive = (1u128 << (bits - 1)) - 1;
    let limit = if negative {
        max_positive + 1
    } else {
        max_positive
    };
    let start = i;
    let mut acc: u128 = 0;
    let mut overflow = false;
    while let Some(digit) = text.get(i).and_then(|&b| char::from(b).to_digit(radix)) {
        if !overflow {
            acc = acc * u128::from(radix) + u128::from(digit);
            if acc > limit {
                overflow = true;
            }
        }
        i += 1;
    }
    if i == start {
        return (0, 0, false);
    }
    let value = if overflow {
        if negative {
            i64::MIN >> (64 - bits)
        } else {
            max_positive as i64
        }
    } else if negative {
        (acc as i128).wrapping_neg() as i64
    } else {
        acc as i64
    };
    (value, i, overflow)
}

/// `int isatty(int fd)`: the emulated process has no terminal, so 0 with
/// `errno = ENOTTY`.
pub struct Isatty;
impl SimProcedure for Isatty {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.set_errno(ENOTTY)?;
        emu.write_return_val(0)?;
        Ok(HleResult::Continue)
    }
}

/// `sighandler_t signal(int, sighandler_t)`: returns `SIG_DFL` (0) and
/// records nothing; the emulator delivers no asynchronous signals here.
pub struct Signal;
impl SimProcedure for Signal {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.write_return_val(0)?;
        Ok(HleResult::Continue)
    }
}

/// `int *__errno_location(void)`: the address of the single errno cell.
pub struct ErrnoLocation;
impl SimProcedure for ErrnoLocation {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let address = emu.errno_address()?;
        emu.write_return_val(address)?;
        Ok(HleResult::Continue)
    }
}

struct PrintfSpec {
    left: bool,
    plus: bool,
    space: bool,
    alt: bool,
    zero: bool,
    width: usize,
    precision: Option<usize>,
    signed_mod: SignedMod,
}

#[derive(Clone, Copy)]
enum SignedMod {
    Default,
    Char,
    Short,
    Wide,
}

fn printf_number(bytes: &[u8], i: &mut usize) -> usize {
    let mut n = 0usize;
    while let Some(&b) = bytes.get(*i).filter(|b| b.is_ascii_digit()) {
        n = n.saturating_mul(10).saturating_add(usize::from(b - b'0'));
        *i += 1;
    }
    n
}

fn printf_length(bytes: &[u8], pointer_size: u8) -> (SignedMod, usize) {
    match bytes {
        [b'h', b'h', ..] => (SignedMod::Char, 2),
        [b'h', ..] => (SignedMod::Short, 1),
        [b'l', b'l', ..] => (SignedMod::Wide, 2),
        [b'l' | b'j', ..] => (SignedMod::Wide, 1),
        [b'z' | b't', ..] if pointer_size == 8 => (SignedMod::Wide, 1),
        [b'z' | b't', ..] => (SignedMod::Default, 1),
        _ => (SignedMod::Default, 0),
    }
}

fn printf_flags(bytes: &[u8], start: usize) -> (PrintfSpec, usize) {
    let mut i = start;
    let mut spec = PrintfSpec {
        left: false,
        plus: false,
        space: false,
        alt: false,
        zero: false,
        width: 0,
        precision: None,
        signed_mod: SignedMod::Default,
    };
    while i < bytes.len() {
        match bytes[i] {
            b'-' => spec.left = true,
            b'+' => spec.plus = true,
            b' ' => spec.space = true,
            b'#' => spec.alt = true,
            b'0' => spec.zero = true,
            _ => break,
        }
        i += 1;
    }
    (spec, i)
}

fn parse_printf_spec(
    emu: &mut Emulator,
    bytes: &[u8],
    start: usize,
    arg_i: &mut usize,
) -> Option<(PrintfSpec, u8, usize)> {
    let (mut spec, mut i) = printf_flags(bytes, start);
    let mut star = || {
        let value = emu.read_arg(*arg_i).unwrap_or(0) as i32;
        *arg_i += 1;
        value
    };
    if bytes.get(i) == Some(&b'*') {
        let width = star();
        spec.left |= width < 0;
        spec.width = width.unsigned_abs() as usize;
        i += 1;
    } else {
        spec.width = printf_number(bytes, &mut i);
    }
    if bytes.get(i) == Some(&b'.') {
        i += 1;
        spec.precision = if bytes.get(i) == Some(&b'*') {
            i += 1;
            usize::try_from(star()).ok()
        } else {
            Some(printf_number(bytes, &mut i))
        };
    }
    let (modifier, skip) = printf_length(&bytes[i..], emu.arch.pointer_size);
    spec.signed_mod = modifier;
    i += skip;
    bytes.get(i).map(|&conv| (spec, conv, i))
}

fn push_padded(out: &mut String, prefix: &str, body: &str, spec: &PrintfSpec, allow_zero: bool) {
    let total = prefix.len() + body.len();
    let pad = spec.width.saturating_sub(total).min(4096);
    let zero_pad = !spec.left && allow_zero && spec.zero;
    if !spec.left && !zero_pad {
        out.extend(std::iter::repeat_n(' ', pad));
    }
    out.push_str(prefix);
    if zero_pad {
        out.extend(std::iter::repeat_n('0', pad));
    }
    out.push_str(body);
    if spec.left {
        out.extend(std::iter::repeat_n(' ', pad));
    }
}

fn format_int_field(out: &mut String, prefix: &str, mut digits: String, spec: &PrintfSpec) {
    if let Some(prec) = spec.precision {
        if prec == 0 && digits == "0" {
            digits.clear();
        } else if digits.len() < prec {
            let need = (prec - digits.len()).min(4096);
            digits = format!("{}{digits}", "0".repeat(need));
        }
    }
    let allow_zero = spec.precision.is_none();
    push_padded(out, prefix, &digits, spec, allow_zero);
}

fn format_signed_field(out: &mut String, raw: u64, spec: &PrintfSpec) {
    let signed = match spec.signed_mod {
        SignedMod::Char => (raw as i8) as i64,
        SignedMod::Short => (raw as i16) as i64,
        SignedMod::Wide => raw as i64,
        SignedMod::Default => (raw as i32) as i64,
    };
    let prefix = if signed < 0 {
        "-"
    } else if spec.plus {
        "+"
    } else if spec.space {
        " "
    } else {
        ""
    };
    format_int_field(out, prefix, signed.unsigned_abs().to_string(), spec);
}

fn format_unsigned_field(out: &mut String, raw: u64, spec: &PrintfSpec, conv: u8) {
    let val = match spec.signed_mod {
        SignedMod::Char => u64::from(raw as u8),
        SignedMod::Short => u64::from(raw as u16),
        SignedMod::Wide => raw,
        SignedMod::Default => u64::from(raw as u32),
    };
    let (prefix, digits) = match conv {
        b'u' => ("", format!("{val}")),
        b'x' => (
            if spec.alt && val != 0 { "0x" } else { "" },
            format!("{val:x}"),
        ),
        b'X' => (
            if spec.alt && val != 0 { "0X" } else { "" },
            format!("{val:X}"),
        ),
        _ => (
            if spec.alt && val != 0 { "0" } else { "" },
            format!("{val:o}"),
        ),
    };
    format_int_field(out, prefix, digits, spec);
}

/// Format guest arguments starting at `first_arg`, after the format string.
pub fn format_printf(emu: &mut Emulator, fmt: &str, first_arg: usize) -> Result<String> {
    let mut out = String::new();
    let mut arg_i = first_arg;
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        let spec_start = i;
        i += 1;
        if i >= bytes.len() {
            out.push('%');
            break;
        }
        let Some((spec, conv, end)) = parse_printf_spec(emu, bytes, i, &mut arg_i) else {
            out.push_str(&String::from_utf8_lossy(&bytes[spec_start..]));
            break;
        };
        i = end;
        match conv {
            b'%' => out.push('%'),
            b's' => {
                let p = emu.read_arg(arg_i).unwrap_or(0);
                arg_i += 1;
                let raw = read_string(emu, p)?;
                let text = match spec.precision {
                    Some(prec) if prec < raw.len() => {
                        String::from_utf8_lossy(&raw.as_bytes()[..prec]).into_owned()
                    }
                    _ => raw,
                };
                push_padded(&mut out, "", &text, &spec, false);
            }
            b'c' => {
                let v = emu.read_arg(arg_i).unwrap_or(0) as u8;
                arg_i += 1;
                let ch = [v];
                let s = std::str::from_utf8(&ch).unwrap_or("?");
                push_padded(&mut out, "", s, &spec, false);
            }
            b'd' | b'i' => {
                let raw = emu.read_arg(arg_i).unwrap_or(0);
                arg_i += 1;
                format_signed_field(&mut out, raw, &spec);
            }
            b'u' | b'x' | b'X' | b'o' => {
                let raw = emu.read_arg(arg_i).unwrap_or(0);
                arg_i += 1;
                format_unsigned_field(&mut out, raw, &spec, conv);
            }
            b'p' => {
                let v = emu.read_arg(arg_i).unwrap_or(0);
                arg_i += 1;
                let text = if v == 0 {
                    "(nil)".to_string()
                } else {
                    format!("0x{v:x}")
                };
                push_padded(&mut out, "", &text, &spec, false);
            }
            _ => {
                out.push_str(&String::from_utf8_lossy(&bytes[spec_start..=end]));
            }
        }
        i += 1;
    }
    Ok(out)
}

/// musl's internal `FILE.fd` field offset. Confirmed empirically against two
/// independent musl builds (Homebrew `musl-cross` 0.9.11 and Zig's own
/// bundled musl, both x86-64): `fileno()`/`fileno_unlocked()` both compile
/// to `mov e_x, dword ptr [f + 0x78]`. `stdio_impl.h` (where `fd` is
/// actually declared) is a musl-internal header neither toolchain installs,
/// so this was read directly out of the compiled function rather than
/// guessed or copied from an unverified source.
const MUSL_FILE_FD_OFFSET: u64 = 0x78;

/// `ssize_t getline(char **lineptr, size_t *n, FILE *stream)`.
///
/// This emulator's Linux HLE has no `fopen`/`FILE*` subsystem at all -- no
/// `fopen`, no `fread`, no buffered stdio of any kind -- so `stream` is
/// whatever bit pattern the guest's own musl libc happens to have put there,
/// and the only thing needed out of it is the underlying fd, which musl's
/// `FILE` struct carries at a fixed offset regardless of *which* stream it
/// is. Reading that fd directly (rather than special-casing "is this
/// stdin?") means `getline(&buf, &n, stdin)` and `getline(&buf, &n,
/// fopen("data.txt", "r"))` both work through the exact path `SysRead`
/// already uses (`emu.vfs.read`), uniformly, with no separate stdin case.
///
/// Musl only, deliberately: glibc's `_IO_FILE` is a different struct with
/// `fd` at a different offset, and there is no signal available here to
/// distinguish the two ABIs. A mismatched libc reading garbage at +0x78 is
/// very unlikely to land on a small integer matching a real registered fd,
/// so `emu.vfs.read` on it almost always fails immediately and this
/// declines (returns -1, the real `getline` EOF/error contract) rather than
/// silently returning wrong data -- but this is not a proof, just the
/// reason a wrong-ABI case is expected to fail loud rather than quiet.
///
/// Growable buffer: accumulated on the host side in a plain `Vec<u8>`
/// first, written to a single freshly `heap_alloc`'d guest buffer sized
/// exactly right, once, at the end. This bump allocator has no working
/// `realloc` -- `Free`'s own doc comment already establishes that freeing
/// (and therefore growing an existing block in place) is a no-op here -- so
/// allocating fresh and abandoning whatever `*lineptr` pointed to is the
/// same simplification the rest of this allocator already makes, not a new
/// one.
pub struct Getline;
impl SimProcedure for Getline {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let lineptr = emu.read_arg(0).unwrap_or(0);
        let nptr = emu.read_arg(1).unwrap_or(0);
        let stream = emu.read_arg(2).unwrap_or(0);

        let fd = {
            let ram = emu.state.ram_space();
            let addr = stream.saturating_add(MUSL_FILE_FD_OFFSET);
            match emu.state.read_space(ram, addr, 4) {
                Ok(bytes) if bytes.len() == 4 => super::guest_load(emu, &bytes) as u32 as i32,
                _ => {
                    tracing::warn!(
                        "getline(stream=0x{stream:X}): could not read FILE.fd at +0x{MUSL_FILE_FD_OFFSET:X}; declining"
                    );
                    emu.write_return_val((-1i64) as u64)?;
                    return Ok(HleResult::Continue);
                }
            }
        };
        if fd < 0 {
            emu.write_return_val((-1i64) as u64)?;
            return Ok(HleResult::Continue);
        }
        let fd = fd as u64;

        // A real stream ends at EOF; this only guards one that somehow never
        // does, so a bad guest can't hang the emulator inside one call.
        const MAX_LINE: usize = 1 << 20;
        let mut line = Vec::new();
        loop {
            if line.len() >= MAX_LINE {
                tracing::warn!("getline(fd={fd}): {MAX_LINE} bytes with no newline, stopping");
                break;
            }
            match emu.vfs.read(fd, 1) {
                Ok(bytes) if !bytes.is_empty() => {
                    let byte = bytes[0];
                    line.push(byte);
                    if byte == b'\n' {
                        break;
                    }
                }
                // Empty read (EOF) or a VFS error either way stop; both mean
                // "nothing more is coming from this fd".
                _ => break,
            }
        }

        if line.is_empty() {
            // Real getline's contract at EOF with nothing read: return -1
            // and leave *lineptr/*n exactly as the caller had them.
            emu.write_return_val((-1i64) as u64)?;
            return Ok(HleResult::Continue);
        }

        line.push(0); // NUL terminator; not part of the returned length.
        let buf = emu.heap_alloc(line.len() as u64)?;
        emu.hle_write(buf, &line)?;
        if lineptr != 0 {
            let bytes = super::guest_word(emu, buf);
            emu.hle_write(lineptr, &bytes)?;
        }
        if nptr != 0 {
            let bytes = super::guest_word(emu, line.len() as u64);
            emu.hle_write(nptr, &bytes)?;
        }
        let read_len = (line.len() - 1) as u64; // excludes the NUL, includes '\n'
        tracing::info!("SimProcedure: getline(...) -> {read_len} bytes into 0x{buf:X}");
        emu.write_return_val(read_len)?;
        Ok(HleResult::Continue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MachineState;
    use crate::arch::ArchInfo;
    use crate::core::Emulator;
    use crate::os::LinuxEnv;
    use fission_loader::loader::LoadedBinary;
    use fission_sleigh::runtime::RuntimeSleighFrontend;
    use std::path::PathBuf;

    #[test]
    fn format_printf_honors_flags_width_precision_and_length() {
        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);
        emu.state
            .write_ram_unwatched(base, b"ab\0abcdef\0")
            .unwrap();
        emu.write_register_u64("RDI", 0x5).unwrap();
        emu.write_register_u64("RSI", 42).unwrap();
        emu.write_register_u64("RDX", base).unwrap();
        emu.write_register_u64("RCX", base + 3).unwrap();
        emu.write_register_u64("R8", 7).unwrap();
        let out = format_printf(&mut emu, "[%02x] [%5d] [%-4s] [%.3s] %d", 0).unwrap();
        assert_eq!(out, "[05] [   42] [ab  ] [abc] 7");

        emu.write_register_u64("RDI", 0x1f).unwrap();
        emu.write_register_u64("RSI", 5).unwrap();
        emu.write_register_u64("RDX", 6).unwrap();
        emu.write_register_u64("RCX", 255).unwrap();
        emu.write_register_u64("R8", 0).unwrap();
        let out2 = format_printf(&mut emu, "[%08lx] %llu %zu %X %p-ok", 0).unwrap();
        assert_eq!(out2, "[0000001f] 5 6 FF (nil)-ok");

        // Negative signed integer with zero-pad and width, plus `+` and `#x`.
        emu.write_register_u64("RDI", (-7i32) as u64).unwrap();
        emu.write_register_u64("RSI", 9).unwrap();
        emu.write_register_u64("RDX", 0x2a).unwrap();
        let out3 = format_printf(&mut emu, "%05d %+d %#x", 0).unwrap();
        assert_eq!(out3, "-0007 +9 0x2a");
    }

    #[test]
    fn libc_lseek_sign_extends_32_bit_offsets() {
        assert_eq!(libc_lseek_offset(u32::MAX as u64, 4), -1);
        assert_eq!(libc_lseek_offset(0xffff_fffe, 4), -2);
        assert_eq!(libc_lseek_offset(u64::MAX, 8), -1);
    }

    #[test]
    fn libc_open_rejects_unknown_paths_without_create() {
        use crate::os::vfs::HostFiles;

        let mut emu = tiny_emu();
        emu.vfs.host_files = HostFiles::Deny;
        let path = emu.heap_alloc(32).expect("guest path");
        emu.state
            .write_ram_unwatched(path, b"missing.txt\0")
            .expect("write path");
        emu.write_register_u64("RDI", path).unwrap();
        emu.write_register_u64("RSI", 0).unwrap(); // O_RDONLY

        Open.run(&mut emu).expect("open");

        assert_eq!(emu.read_register_u64("RAX").unwrap(), u64::MAX);
        assert!(!emu.vfs.contains_fd(3));
    }

    fn tiny_emu() -> Emulator {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/linux_x64_hello_sys.elf");
        let binary = LoadedBinary::from_file(&path).expect("fixture");
        let mut state = MachineState::new();
        let _ = crate::os::linux::loader::load_elf(&mut state, &binary);
        let load_spec = binary.load_spec().expect("load_spec").clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        let lang_id = load_spec.pair.language_id.as_str();
        let arch = ArchInfo::from_language_id(lang_id, Some(&binary)).unwrap();
        Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).unwrap()
    }

    /// Map a scratch region and return its base; strings go at fixed offsets.
    fn text_region(emu: &mut Emulator) -> u64 {
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);
        base
    }

    fn put(emu: &mut Emulator, at: u64, bytes: &[u8]) {
        emu.state.write_ram_unwatched(at, bytes).unwrap();
    }

    fn get(emu: &mut Emulator, at: u64, len: usize) -> Vec<u8> {
        emu.state
            .read_space(emu.state.ram_space(), at, len)
            .unwrap()
    }

    fn errno_value(emu: &mut Emulator) -> u32 {
        let at = emu.errno_address().unwrap();
        u32::from_le_bytes(get(emu, at, 4).try_into().unwrap())
    }

    /// Write `path` (NUL-terminated) at `at` and return `at`.
    fn put_path(emu: &mut Emulator, at: u64, path: &[u8]) -> u64 {
        let mut bytes = path.to_vec();
        bytes.push(0);
        put(emu, at, &bytes);
        at
    }

    fn denied_emu() -> Emulator {
        let mut emu = tiny_emu();
        emu.vfs.host_files = crate::os::vfs::HostFiles::Deny;
        emu
    }

    fn ret(emu: &mut Emulator) -> u64 {
        emu.read_register_u64("RAX").unwrap()
    }

    #[test]
    fn atoi_parses_signed_decimal_prefix() {
        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x1000, crate::pcode::page_map::prot::RW, true);
        emu.state.write_ram_unwatched(base, b"  42\n\0").unwrap();
        emu.write_register_u64("RDI", base).unwrap();
        Atoi.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 42);

        emu.state.write_ram_unwatched(base, b"-17x\0").unwrap();
        emu.write_register_u64("RDI", base).unwrap();
        Atoi.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap() as i32, -17);
    }

    #[test]
    fn path_error_flags_long_paths_and_components() {
        assert_eq!(path_error(b"short/path"), None);
        assert_eq!(path_error(&[b'a'; 255]), None);
        assert_eq!(path_error(&[b'a'; 256]), Some(36));
        let long_total = [b"d/".repeat(2048), b"x".to_vec()].concat();
        assert_eq!(long_total.len(), 4097);
        assert_eq!(path_error(&long_total), Some(36));
        let mut ok_total = b"d/".repeat(2047);
        ok_total.push(b'x');
        assert_eq!(ok_total.len(), 4095);
        assert_eq!(path_error(&ok_total), None);
    }

    #[test]
    fn stat_of_long_component_is_enametoolong() {
        let mut emu = denied_emu();
        let base = text_region(&mut emu);
        put_path(
            &mut emu,
            base,
            format!("/tmp/{}", "a".repeat(256)).as_bytes(),
        );
        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", base + 0x800).unwrap();
        Stat::Plain.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu) as i64, -1);
        assert_eq!(errno_value(&mut emu), 36);
    }

    #[test]
    fn open_of_long_component_is_enametoolong() {
        let mut emu = denied_emu();
        let base = text_region(&mut emu);
        put_path(&mut emu, base, "b".repeat(300).as_bytes());
        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", 0).unwrap();
        Open.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu) as i64, -1);
        assert_eq!(errno_value(&mut emu), 36);
        assert!(!emu.vfs.contains_fd(3));
    }

    #[test]
    fn stat_of_unknown_path_is_enoent() {
        let mut emu = denied_emu();
        emu.vfs.seed_path("/d/known.txt", b"k".to_vec());
        let base = text_region(&mut emu);
        for (path, ok) in [("/d/missing", false), ("/d/known.txt", true), ("/d", true)] {
            put_path(&mut emu, base, path.as_bytes());
            put(&mut emu, base + 0x800, &[0xEE; 144]);
            emu.write_register_u64("RDI", base).unwrap();
            emu.write_register_u64("RSI", base + 0x800).unwrap();
            Stat::Plain.run(&mut emu).unwrap();
            if ok {
                assert_eq!(ret(&mut emu), 0, "{path}");
            } else {
                assert_eq!(ret(&mut emu) as i64, -1, "{path}");
                assert_eq!(errno_value(&mut emu), 2, "{path}");
                assert_eq!(
                    get(&mut emu, base + 0x800, 4),
                    [0xEE; 4],
                    "buffer untouched"
                );
            }
        }
    }

    #[test]
    fn open_of_missing_path_sets_enoent() {
        let mut emu = denied_emu();
        let base = text_region(&mut emu);
        put_path(&mut emu, base, b"nope.txt");
        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", 0).unwrap();
        Open.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu) as i64, -1);
        assert_eq!(errno_value(&mut emu), 2);
    }

    #[test]
    fn lxstat_matches_xstat_for_regular_file() {
        let env = LinuxEnv::new();
        for (lx, x) in [("__lxstat", "__xstat"), ("__lxstat64", "__xstat64")] {
            let mut results = Vec::new();
            for name in [lx, x] {
                let mut emu = denied_emu();
                emu.vfs.seed_path("data.bin", vec![7; 1234]);
                let base = text_region(&mut emu);
                put_path(&mut emu, base, b"data.bin");
                put(&mut emu, base + 0x800, &[0xEE; 144]);
                emu.write_register_u64("RDI", 1).unwrap(); // _STAT_VER_LINUX
                emu.write_register_u64("RSI", base).unwrap();
                emu.write_register_u64("RDX", base + 0x800).unwrap();
                env.simos.procedures[name].run(&mut emu).unwrap();
                assert_eq!(ret(&mut emu), 0, "{name}");
                results.push(get(&mut emu, base + 0x800, 144));
            }
            assert_eq!(results[0], results[1], "{lx} vs {x}");
            // st_size at offset 48 on x86-64.
            assert_eq!(
                u64::from_le_bytes(results[0][48..56].try_into().unwrap()),
                1234
            );
        }
    }

    #[test]
    fn unlink_removes_vfs_file_and_enoent_after() {
        let mut emu = denied_emu();
        emu.vfs.seed_path("/work/out.txt", b"x".to_vec());
        let base = text_region(&mut emu);
        put_path(&mut emu, base, b"/work/out.txt");
        emu.write_register_u64("RDI", base).unwrap();
        Unlink.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu), 0);
        assert!(!emu.vfs.path_known("/work/out.txt"));
        assert!(!emu.vfs.path_known("out.txt"), "basename alias left behind");
        emu.write_register_u64("RDI", base).unwrap();
        Unlink.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu) as i64, -1);
        assert_eq!(errno_value(&mut emu), 2);
    }

    #[test]
    fn unlink_of_host_file_is_eacces_seeded_or_not() {
        let host = std::env::current_exe().unwrap();
        let host = host.to_str().unwrap().to_string();
        for seed in [false, true] {
            let mut emu = tiny_emu();
            emu.vfs.host_files = crate::os::vfs::HostFiles::Allow;
            if seed {
                emu.vfs.seed_path(host.clone(), b"x".to_vec());
            }
            let base = text_region(&mut emu);
            put_path(&mut emu, base, host.as_bytes());
            emu.write_register_u64("RDI", base).unwrap();
            Unlink.run(&mut emu).unwrap();
            assert_eq!(ret(&mut emu) as i64, -1, "seed={seed}");
            assert_eq!(errno_value(&mut emu), 13, "seed={seed}");
            assert!(emu.vfs.path_known(&host), "seed={seed}");
        }
    }

    #[test]
    fn unlink_of_long_name_is_enametoolong() {
        let mut emu = denied_emu();
        let base = text_region(&mut emu);
        put_path(&mut emu, base, "c".repeat(256).as_bytes());
        emu.write_register_u64("RDI", base).unwrap();
        Unlink.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu) as i64, -1);
        assert_eq!(errno_value(&mut emu), 36);
    }

    #[test]
    fn utime_chmod_chown_succeed_on_known_path_enoent_otherwise() {
        let env = LinuxEnv::new();
        for name in ["utime", "utimes", "chmod", "chown", "lchown"] {
            let mut emu = denied_emu();
            emu.vfs.seed_path("known.txt", b"k".to_vec());
            let base = text_region(&mut emu);
            put_path(&mut emu, base, b"known.txt");
            put_path(&mut emu, base + 0x100, b"unknown.txt");
            emu.write_register_u64("RDI", base).unwrap();
            env.simos.procedures[name].run(&mut emu).unwrap();
            assert_eq!(ret(&mut emu), 0, "{name} on known path");
            emu.write_register_u64("RDI", base + 0x100).unwrap();
            env.simos.procedures[name].run(&mut emu).unwrap();
            assert_eq!(ret(&mut emu) as i64, -1, "{name} on unknown path");
            assert_eq!(errno_value(&mut emu), 2, "{name}");
        }
    }

    #[test]
    fn opendir_readdir_closedir_lists_vfs_dir_then_null() {
        let mut emu = denied_emu();
        emu.vfs.seed_path("/data/a.txt", b"a".to_vec());
        emu.vfs.seed_path("/data/b.txt", b"b".to_vec());
        emu.vfs.seed_path("/data/sub/c.txt", b"c".to_vec());
        emu.vfs.seed_path("/other/z.txt", b"z".to_vec());
        let base = text_region(&mut emu);
        put_path(&mut emu, base, b"/data");
        emu.write_register_u64("RDI", base).unwrap();
        Opendir.run(&mut emu).unwrap();
        let dirp = ret(&mut emu);
        assert_ne!(dirp, 0);

        let mut seen = Vec::new();
        loop {
            emu.write_register_u64("RDI", dirp).unwrap();
            Readdir.run(&mut emu).unwrap();
            let ent = ret(&mut emu);
            if ent == 0 {
                break;
            }
            let rec = get(&mut emu, ent, 280);
            assert_eq!(u16::from_le_bytes(rec[16..18].try_into().unwrap()), 280);
            let name_end = rec[19..].iter().position(|&b| b == 0).unwrap();
            let name = String::from_utf8(rec[19..19 + name_end].to_vec()).unwrap();
            seen.push((name, rec[18]));
        }
        assert_eq!(
            seen,
            vec![
                ("a.txt".to_string(), 8),
                ("b.txt".to_string(), 8),
                ("sub".to_string(), 4)
            ]
        );
        // Still NULL after the end, and closedir succeeds.
        emu.write_register_u64("RDI", dirp).unwrap();
        Readdir.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu), 0);
        emu.write_register_u64("RDI", dirp).unwrap();
        Closedir.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu), 0);
    }

    #[test]
    fn opendir_errors_and_root_listing() {
        let mut emu = denied_emu();
        emu.vfs.seed_path("/data/a.txt", b"a".to_vec());
        emu.vfs.seed_path("top.txt", b"t".to_vec());
        let base = text_region(&mut emu);
        for (path, errno) in [
            (&b"/missing"[..], 2),
            (&b"/data/a.txt"[..], 20),
            (&b""[..], 2),
        ] {
            put_path(&mut emu, base, path);
            emu.write_register_u64("RDI", base).unwrap();
            Opendir.run(&mut emu).unwrap();
            assert_eq!(ret(&mut emu), 0, "{path:?}");
            assert_eq!(errno_value(&mut emu), errno, "{path:?}");
        }
        put_path(&mut emu, base, "d".repeat(256).as_bytes());
        emu.write_register_u64("RDI", base).unwrap();
        Opendir.run(&mut emu).unwrap();
        assert_eq!(errno_value(&mut emu), 36);
        // "." lists only top-level relative seeds (no basename aliases).
        assert_eq!(
            emu.vfs.dir_entries("."),
            Some(vec![("top.txt".into(), false)])
        );
        assert_eq!(emu.vfs.dir_entries("/"), Some(vec![("data".into(), true)]));
        assert_eq!(
            emu.vfs.dir_entries("/data/"),
            Some(vec![("a.txt".into(), false)])
        );
    }

    #[test]
    fn strcpy_copies_through_nul_and_returns_dest() {
        let mut emu = tiny_emu();
        let base = text_region(&mut emu);
        put(&mut emu, base, b"hello\0");
        put(&mut emu, base + 0x100, &[0xAA; 16]);
        emu.write_register_u64("RDI", base + 0x100).unwrap();
        emu.write_register_u64("RSI", base).unwrap();
        Strcpy.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), base + 0x100);
        assert_eq!(get(&mut emu, base + 0x100, 8), b"hello\0\xAA\xAA");
    }

    #[test]
    fn strcat_appends_and_returns_dest() {
        let mut emu = tiny_emu();
        let base = text_region(&mut emu);
        put(&mut emu, base, b"abc\0\xAA\xAA\xAA\xAA\xAA");
        put(&mut emu, base + 0x100, b"de\0");
        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", base + 0x100).unwrap();
        Strcat.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), base);
        assert_eq!(get(&mut emu, base, 6), b"abcde\0");
    }

    /// The destination inherits the source's shadow byte for byte, as with
    /// `memcpy`; untainted source bytes leave untainted destination bytes.
    #[test]
    fn strcpy_and_strcat_preserve_source_shadow() {
        let mut emu = tiny_emu();
        let base = text_region(&mut emu);
        let ram = emu.state.ram_space();
        put(&mut emu, base, b"abc\0");
        emu.state.set_shadow_memory(ram, base, 7);
        emu.state.set_shadow_memory(ram, base + 2, 9);
        let dest = base + 0x100;
        put(&mut emu, dest, &[0xAA; 16]);
        emu.state.set_shadow_memory(ram, dest + 1, 5);
        emu.write_register_u64("RDI", dest).unwrap();
        emu.write_register_u64("RSI", base).unwrap();
        Strcpy.run(&mut emu).unwrap();
        assert_eq!(get(&mut emu, dest, 4), b"abc\0");
        assert_eq!(emu.state.get_shadow_memory(ram, dest), Some(7));
        assert_eq!(emu.state.get_shadow_memory(ram, dest + 1), None);
        assert_eq!(emu.state.get_shadow_memory(ram, dest + 2), Some(9));
        assert_eq!(emu.state.get_shadow_memory(ram, dest + 3), None);

        // "abc" + "abc": the appended copy lands at dest + 3.
        Strcat.run(&mut emu).unwrap();
        assert_eq!(get(&mut emu, dest, 7), b"abcabc\0");
        assert_eq!(emu.state.get_shadow_memory(ram, dest + 3), Some(7));
        assert_eq!(emu.state.get_shadow_memory(ram, dest + 4), None);
        assert_eq!(emu.state.get_shadow_memory(ram, dest + 5), Some(9));
        assert_eq!(emu.state.get_shadow_memory(ram, dest + 6), None);
    }

    /// A stub write next to a watch, ending exactly where it starts, is not
    /// a hit; one byte further is.
    #[test]
    fn memcpy_outside_watch_does_not_hit() {
        let mut emu = tiny_emu();
        let base = text_region(&mut emu);
        put(&mut emu, base, &[0x11; 16]);
        let watched = base + 0x110;
        emu.set_watchpoint(watched, 8, false, true);
        emu.write_register_u64("RDI", base + 0x100).unwrap();
        emu.write_register_u64("RSI", base).unwrap();
        emu.write_register_u64("RDX", 16).unwrap();
        Memcpy.run(&mut emu).unwrap();
        assert!(!emu.watch_pending(), "a copy beside the watch hit it");

        emu.write_register_u64("RDX", 0x11).unwrap();
        Memcpy.run(&mut emu).unwrap();
        let hit = emu.last_watch_hit().expect("a copy into the watch hit it");
        assert_eq!(
            (hit.address, hit.size, hit.write),
            (base + 0x100, 0x11, true)
        );
        assert_eq!(hit.value, 0x1111_1111_1111_1111);
    }

    #[test]
    fn rindex_finds_last_and_null_when_absent() {
        let mut emu = tiny_emu();
        let base = text_region(&mut emu);
        put(&mut emu, base, b"a/b/c\0");
        let call = |emu: &mut Emulator, c: u64| {
            emu.write_register_u64("RDI", base).unwrap();
            emu.write_register_u64("RSI", c).unwrap();
            Rindex.run(emu).unwrap();
            emu.read_register_u64("RAX").unwrap()
        };
        assert_eq!(call(&mut emu, b'/' as u64), base + 3);
        assert_eq!(call(&mut emu, b'z' as u64), 0);
        // The terminator counts as part of the string.
        assert_eq!(call(&mut emu, 0), base + 5);
    }

    #[test]
    fn strtol_parses_base_10_16_0_and_sets_endptr() {
        let mut emu = tiny_emu();
        let base = text_region(&mut emu);
        let end = base + 0x800;
        let call = |emu: &mut Emulator, text: &[u8], radix: u64| {
            put(emu, base, text);
            emu.write_register_u64("RDI", base).unwrap();
            emu.write_register_u64("RSI", end).unwrap();
            emu.write_register_u64("RDX", radix).unwrap();
            Strtol.run(emu).unwrap();
            let value = emu.read_register_u64("RAX").unwrap() as i64;
            let stop = u64::from_le_bytes(get(emu, end, 8).try_into().unwrap());
            (value, stop - base)
        };
        assert_eq!(call(&mut emu, b"  -42x\0", 10), (-42, 5));
        assert_eq!(call(&mut emu, b"ff\0", 16), (255, 2));
        assert_eq!(call(&mut emu, b"0x1F!\0", 16), (31, 4));
        assert_eq!(call(&mut emu, b"0x1F\0", 0), (31, 4));
        assert_eq!(call(&mut emu, b"010\0", 0), (8, 3));
        assert_eq!(call(&mut emu, b"99\0", 0), (99, 2));
        // No digits: value 0 and endptr back at the start.
        assert_eq!(call(&mut emu, b"zzz\0", 10), (0, 0));
        // Overflow clamps to LONG_MAX and sets ERANGE.
        assert_eq!(
            call(&mut emu, b"99999999999999999999\0", 10),
            (i64::MAX, 20)
        );
        assert_eq!(errno_value(&mut emu), 34);
    }

    #[test]
    fn isatty_returns_0_and_sets_enotty() {
        let mut emu = tiny_emu();
        emu.write_register_u64("RDI", 1).unwrap();
        Isatty.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 0);
        assert_eq!(errno_value(&mut emu), 25);
    }

    #[test]
    fn signal_returns_sig_dfl() {
        let mut emu = tiny_emu();
        emu.write_register_u64("RDI", 2).unwrap();
        emu.write_register_u64("RSI", 0x401000).unwrap();
        emu.write_register_u64("RAX", 0xdead).unwrap();
        Signal.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 0);
    }

    #[test]
    fn errno_location_is_stable_nonzero_writable() {
        let mut emu = tiny_emu();
        ErrnoLocation.run(&mut emu).unwrap();
        let first = emu.read_register_u64("RAX").unwrap();
        assert_ne!(first, 0);
        ErrnoLocation.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), first);
        put(&mut emu, first, &7u32.to_le_bytes());
        assert_eq!(errno_value(&mut emu), 7);
        emu.set_errno(2).unwrap();
        assert_eq!(get(&mut emu, first, 4), 2u32.to_le_bytes());
    }

    #[test]
    fn errno_cell_address_survives_runtime_state_restore() {
        use crate::concolic::GuestRuntimeState;
        let mut emu = tiny_emu();
        let before = GuestRuntimeState::capture(&mut emu).unwrap();
        assert_eq!(before.errno_cell, None);
        let cell = emu.errno_address().unwrap();
        let after = GuestRuntimeState::capture(&mut emu).unwrap();
        assert_eq!(after.errno_cell, Some(cell));
        before.restore(&mut emu).unwrap();
        assert_eq!(emu.errno_cell, None);
        after.restore(&mut emu).unwrap();
        assert_eq!(emu.errno_address().unwrap(), cell);
    }

    #[test]
    fn memcpy_and_overlapping_memmove_preserve_source_shadow() {
        let mut emu = tiny_emu();
        let ram = emu.state.ram_space();
        let at = emu.heap_alloc(32).unwrap();
        emu.state.write_ram_unwatched(at, b"abcd").unwrap();
        emu.state.set_shadow_memory(ram, at, 7);
        emu.state.set_shadow_memory(ram, at + 2, 9);
        emu.state.set_shadow_memory(ram, at + 9, 11);
        emu.write_register_u64("RDI", at + 8).unwrap();
        emu.write_register_u64("RSI", at).unwrap();
        emu.write_register_u64("RDX", 4).unwrap();
        Memcpy.run(&mut emu).unwrap();
        assert_eq!(emu.state.read_space(ram, at + 8, 4).unwrap(), b"abcd");
        assert_eq!(emu.state.get_shadow_memory(ram, at + 8), Some(7));
        assert_eq!(emu.state.get_shadow_memory(ram, at + 9), None);
        assert_eq!(emu.state.get_shadow_memory(ram, at + 10), Some(9));
        assert_eq!(emu.read_register_u64("RAX").unwrap(), at + 8);

        emu.write_register_u64("RDI", at + 1).unwrap();
        Memmove.run(&mut emu).unwrap();
        assert_eq!(emu.state.read_space(ram, at, 5).unwrap(), b"aabcd");
        assert_eq!(emu.state.get_shadow_memory(ram, at), Some(7));
        assert_eq!(emu.state.get_shadow_memory(ram, at + 1), Some(7));
        assert_eq!(emu.state.get_shadow_memory(ram, at + 2), None);
        assert_eq!(emu.state.get_shadow_memory(ram, at + 3), Some(9));
        assert_eq!(emu.state.get_shadow_memory(ram, at + 4), None);
    }

    #[test]
    fn memory_hle_refuses_oversized_requests_and_unreadable_sources() {
        let mut emu = tiny_emu();
        let ram = emu.state.ram_space();
        let at = emu.heap_alloc(32).unwrap();
        emu.state.write_ram_unwatched(at, b"sentinel").unwrap();
        emu.write_register_u64("RDI", at).unwrap();
        emu.write_register_u64("RSI", at).unwrap();
        emu.write_register_u64("RDX", HLE_MEMORY_LIMIT + 1).unwrap();
        assert!(Memcpy.run(&mut emu).is_err());
        assert!(Memmove.run(&mut emu).is_err());
        assert!(Memset.run(&mut emu).is_err());
        assert_eq!(emu.state.read_space(ram, at, 8).unwrap(), b"sentinel");

        emu.state.enforce_page_faults = true;
        emu.write_register_u64("RSI", 0).unwrap();
        emu.write_register_u64("RDX", 8).unwrap();
        assert!(Memcpy.run(&mut emu).is_err());
        assert_eq!(emu.state.read_space(ram, at, 8).unwrap(), b"sentinel");
    }

    fn guard_emu() -> Emulator {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/linux_hle_guard.elf");
        let binary = LoadedBinary::from_file(&path).unwrap();
        let mut state = MachineState::new();
        let info = crate::os::linux::loader::load_elf(&mut state, &binary).unwrap();
        let spec = binary.load_spec().unwrap().clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)
            .unwrap()
            .remove(0);
        let arch =
            ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary)).unwrap();
        let mut emu =
            Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).unwrap();
        emu.apply_linux_image(info).unwrap();
        emu
    }

    /// `read(0, buf, (size_t)-1)` returns what standard input holds. It
    /// built a host buffer of the requested count first.
    #[test]
    fn read_of_an_impossible_count_returns_what_stdin_holds() {
        let mut emu = tiny_emu();
        let buf = emu.heap_alloc(64).expect("guest buffer");
        emu.seed_stdin(b"hello");
        emu.write_register_u64("RDI", 0).unwrap();
        emu.write_register_u64("RSI", buf).unwrap();
        emu.write_register_u64("RDX", u64::MAX).unwrap();
        Read.run(&mut emu).expect("read");
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 5);
        let ram = emu.state.ram_space();
        assert_eq!(emu.state.read_space(ram, buf, 5).unwrap(), b"hello");
    }

    /// `malloc((size_t)-1)` and a `calloc` whose product overflows are NULL.
    /// The size saturated to the top of the address space and the break was
    /// moved there, a page at a time.
    #[test]
    fn an_allocation_the_heap_cannot_hold_is_null() {
        let mut emu = tiny_emu();
        for size in [u64::MAX, u64::MAX - 15, 1 << 62] {
            emu.write_register_u64("RDI", size).unwrap();
            Malloc.run(&mut emu).expect("malloc");
            assert_eq!(
                emu.read_register_u64("RAX").unwrap(),
                0,
                "malloc(0x{size:X})"
            );
        }
        emu.write_register_u64("RDI", 1 << 33).unwrap();
        emu.write_register_u64("RSI", 1 << 33).unwrap();
        Calloc.run(&mut emu).expect("calloc");
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 0);

        // Positive control: an ordinary allocation still succeeds, zeroed,
        // and so does a large one that fits.
        emu.write_register_u64("RDI", 3).unwrap();
        emu.write_register_u64("RSI", 16).unwrap();
        Calloc.run(&mut emu).expect("calloc");
        let block = emu.read_register_u64("RAX").unwrap();
        assert_ne!(block, 0);
        let ram = emu.state.ram_space();
        assert_eq!(emu.state.read_space(ram, block, 48).unwrap(), [0u8; 48]);
        emu.write_register_u64("RDI", 1 << 32).unwrap();
        Malloc.run(&mut emu).expect("malloc");
        let big = emu.read_register_u64("RAX").unwrap();
        assert_ne!(big, 0);
        emu.state
            .write_ram_unwatched(big + (1 << 32) - 8, b"the end.")
            .expect("its last bytes are writable");
    }

    /// libc `write` stores what it is given, on any descriptor: it wrote
    /// only to the standard streams and reported success for the rest.
    #[test]
    fn write_to_an_open_file_stores_the_bytes() {
        let mut emu = tiny_emu();
        let buf = emu.heap_alloc(16).expect("guest buffer");
        emu.state.write_ram_unwatched(buf, b"payload").unwrap();
        let fd = emu.vfs.open("out.txt", Vec::new());
        emu.write_register_u64("RDI", fd).unwrap();
        emu.write_register_u64("RSI", buf).unwrap();
        emu.write_register_u64("RDX", 7).unwrap();
        Write.run(&mut emu).expect("write");
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 7);
        assert_eq!(emu.vfs.files[&fd].content.as_slice(), b"payload");

        // A descriptor nobody opened is an error, not a success.
        emu.write_register_u64("RDI", 99).unwrap();
        Write.run(&mut emu).expect("write");
        assert_eq!(emu.read_register_u64("RAX").unwrap(), u64::MAX);
    }

    /// glibc's `__xstat(ver, path, buf)` has a version argument before the
    /// path. Served as `stat(path, buf)`, the version was taken for the path
    /// and the structure was written over the path string.
    #[test]
    fn xstat_reads_its_path_after_the_version_and_fills_the_buffer() {
        let mut emu = tiny_emu();
        let env = LinuxEnv::new();
        let path = emu.heap_alloc(32).expect("path");
        let buf = emu.heap_alloc(256).expect("stat buffer");
        let ram = emu.state.ram_space();
        emu.state
            .write_ram_unwatched(path, b"/etc/passwd\0")
            .unwrap();
        emu.vfs.seed_path("/etc/passwd", b"root:x:0:0".to_vec());
        emu.write_register_u64("RDI", 1).unwrap(); // _STAT_VER
        emu.write_register_u64("RSI", path).unwrap();
        emu.write_register_u64("RDX", buf).unwrap();
        env.simos
            .procedures
            .get("__xstat")
            .expect("__xstat is served")
            .run(&mut emu)
            .expect("__xstat");
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 0);
        assert_eq!(
            emu.state.read_space(ram, path, 12).unwrap(),
            b"/etc/passwd\0",
            "the path is still the path"
        );
        // x86-64 `struct stat`: st_mode at 24, st_size at 48.
        let stat = emu.state.read_space(ram, buf, 144).unwrap();
        assert_eq!(u32::from_le_bytes(stat[24..28].try_into().unwrap()), 0x81B4);
        assert_eq!(u64::from_le_bytes(stat[48..56].try_into().unwrap()), 10);

        // Positive control: `stat(path, buf)` takes them in that order.
        let buf2 = emu.heap_alloc(256).expect("stat buffer");
        emu.write_register_u64("RDI", path).unwrap();
        emu.write_register_u64("RSI", buf2).unwrap();
        env.simos
            .procedures
            .get("stat")
            .unwrap()
            .run(&mut emu)
            .unwrap();
        let stat = emu.state.read_space(ram, buf2, 144).unwrap();
        assert_eq!(u64::from_le_bytes(stat[48..56].try_into().unwrap()), 10);
    }

    #[test]
    fn hle_runtime_guards_use_guest_random_and_sync_fs() {
        let mut emu = guard_emu();
        let info = emu.image_info.as_ref().unwrap();
        let ram = emu.state.ram_space();
        let auxv = emu
            .state
            .read_space(ram, info.auxv, info.auxv_len as usize)
            .unwrap();
        let pair = auxv
            .chunks_exact(16)
            .find(|pair| {
                u64::from_le_bytes(pair[..8].try_into().unwrap())
                    == super::super::image_info::at::RANDOM
            })
            .unwrap();
        let address = u64::from_le_bytes(pair[8..].try_into().unwrap());
        let random: Vec<u8> = (0..16u8)
            .map(|i| 0xd3u8.wrapping_sub(i.wrapping_mul(7)))
            .collect();
        emu.state.write_ram_unwatched(address, &random).unwrap();
        initialize_hle_runtime_guards(&mut emu).unwrap();
        let base = emu.fs_base;
        assert_ne!(base, 0);
        assert_eq!(emu.read_register_u64("FS_OFFSET").unwrap(), base);
        let ram = emu.state.ram_space();
        let data = emu.state.read_space(ram, base, 0x38).unwrap();
        assert_eq!(&data[..8], &base.to_le_bytes());
        assert_eq!(&data[16..24], &base.to_le_bytes());
        assert_eq!(data[0x28], 0);
        assert_eq!(&data[0x29..0x30], &random[1..8]);
        assert_eq!(&data[0x30..0x38], &random[8..]);
        // Repeated entry retains both pointer identity and guest modifications.
        emu.state
            .write_ram_unwatched(base + 0x28, &[0x7b; 8])
            .unwrap();
        let cursor = emu.heap_cursor;
        initialize_hle_runtime_guards(&mut emu).unwrap();
        assert_eq!(emu.fs_base, base);
        assert_eq!(emu.heap_cursor, cursor);
        assert_eq!(
            emu.state.read_space(ram, base + 0x28, 8).unwrap(),
            [0x7b; 8]
        );
    }

    #[test]
    fn hle_runtime_guards_preserve_guest_pointer_and_non_hle_modes() {
        use super::super::{abi::RuntimeGuardLayout, dynlink::DynlinkMode};
        assert!(RuntimeGuardLayout::for_arch(&ArchInfo::x86_32()).is_none());
        assert!(RuntimeGuardLayout::for_arch(&ArchInfo::aarch64()).is_none());
        for mode in [
            DynlinkMode::Static,
            DynlinkMode::Interpreter,
            DynlinkMode::SharedLibs,
        ] {
            let mut emu = guard_emu();
            emu.image_info.as_mut().unwrap().dynlink.mode = mode;
            let cursor = emu.heap_cursor;
            initialize_hle_runtime_guards(&mut emu).unwrap();
            assert_eq!(emu.fs_base, 0);
            assert_eq!(emu.heap_cursor, cursor);
        }
        let mut emu = guard_emu();
        emu.set_fs_base(0x12345000);
        let cursor = emu.heap_cursor;
        initialize_hle_runtime_guards(&mut emu).unwrap();
        assert_eq!(emu.fs_base, 0x12345000);
        assert_eq!(emu.heap_cursor, cursor);
        // A register already installed by guest instructions is preserved too.
        emu.fs_base = 0;
        initialize_hle_runtime_guards(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("FS_OFFSET").unwrap(), 0x12345000);
    }

    #[test]
    fn hle_runtime_guards_reject_missing_random_before_allocating() {
        let mut emu = guard_emu();
        let info = emu.image_info.as_ref().unwrap();
        let addr = info.auxv;
        let len = info.auxv_len as usize;
        emu.state.write_ram_unwatched(addr, &vec![0; len]).unwrap();
        let cursor = emu.heap_cursor;
        assert!(initialize_hle_runtime_guards(&mut emu).is_err());
        assert_eq!(emu.heap_cursor, cursor);
        assert_eq!(emu.fs_base, 0);
        emu.image_info.as_mut().unwrap().auxv_len = u64::MAX;
        assert!(initialize_hle_runtime_guards(&mut emu).is_err());
    }

    #[test]
    fn stack_check_failure_is_a_nonreturning_hle() {
        use crate::os::env::OsEnvironment;
        let mut emu = tiny_emu();
        let env = LinuxEnv::new();
        for name in ["__stack_chk_fail", "__stack_chk_fail_local"] {
            assert!(matches!(
                env.dispatch_hle(&mut emu, name).unwrap(),
                HleResult::Halt(134)
            ));
        }
        assert_eq!(emu.metrics.hle_miss_total(), 0);
    }

    #[test]
    fn printf_formats_basic() {
        let mut emu = tiny_emu();
        // Plant a C string in RAM for %s.
        let s_addr = 0x401000u64;
        emu.state
            .page_map
            .map_region(s_addr, 0x1000, crate::pcode::page_map::prot::RW, true);
        emu.state.write_ram_unwatched(s_addr, b"world\0").unwrap();
        // SysV: arg0=fmt (unused here), arg1=string, arg2=int
        // format_printf starts at first_arg=1 for values after fmt.
        // We set RSI=s_addr (arg1), RDX=42 (arg2) via write_register / read_arg path.
        emu.write_register_u64("RSI", s_addr).unwrap();
        emu.write_register_u64("RDX", 42).unwrap();
        let out = format_printf(&mut emu, "hello %s %d %%", 1).unwrap();
        assert_eq!(out, "hello world 42 %");
    }

    fn libc_read(emu: &mut Emulator, fd: u64, buf: u64, count: u64) -> i64 {
        emu.write_register_u64("RDI", fd).unwrap();
        emu.write_register_u64("RSI", buf).unwrap();
        emu.write_register_u64("RDX", count).unwrap();
        Read.run(emu).unwrap();
        emu.read_register_u64("RAX").unwrap() as i64
    }

    /// `read(fd, ...)` on an open VFS file returns that file's bytes, as the
    /// `read` syscall already does. The libc entry point answered 0 (EOF) for
    /// every fd but 0, so a guest that `open`ed a seeded file and read it
    /// through libc saw an empty file.
    #[test]
    fn libc_read_returns_the_bytes_of_an_open_vfs_file() {
        let mut emu = tiny_emu();
        let fd = emu.vfs.open("data.txt", b"hello world".to_vec());
        let buf = emu.heap_alloc(32).unwrap();

        assert_eq!(libc_read(&mut emu, fd, buf, 5), 5);
        let got = emu.state.read_space(emu.state.ram_space(), buf, 5).unwrap();
        assert_eq!(got, b"hello");
        // The cursor advanced: the next read continues where the first stopped.
        assert_eq!(libc_read(&mut emu, fd, buf, 32), 6);
        let rest = emu.state.read_space(emu.state.ram_space(), buf, 6).unwrap();
        assert_eq!(rest, b" world");
        // And at the end of the file it is EOF, not an error.
        assert_eq!(libc_read(&mut emu, fd, buf, 4), 0);
    }

    #[test]
    fn libc_read_of_an_fd_that_is_not_open_is_an_error() {
        // Positive control for the test above: reading is not simply
        // "succeed for everything but stdin". A closed or never-opened fd is
        // -1, the same answer the syscall gives.
        let mut emu = tiny_emu();
        let buf = emu.heap_alloc(8).unwrap();
        assert_eq!(libc_read(&mut emu, 999, buf, 4), -1);
    }

    #[test]
    fn malloc_bump_distinct() {
        let mut emu = tiny_emu();
        let a = emu.heap_alloc(24).unwrap();
        let b = emu.heap_alloc(24).unwrap();
        assert_ne!(a, b);
        assert!(b >= a + 24);
        // Region is mapped and zeroed.
        let bytes = emu.state.read_space(emu.state.ram_space(), a, 8).unwrap();
        assert_eq!(bytes, vec![0u8; 8]);
    }

    #[test]
    fn arch_prctl_and_segment_fs() {
        use crate::os::env::OsEnvironment;
        let mut emu = tiny_emu();
        // SET_FS
        emu.write_register_u64("RDI", 0x1002).unwrap();
        emu.write_register_u64("RSI", 0x7fff_0000_1000).unwrap();
        crate::os::linux::syscall::SysArchPrctl
            .run(&mut emu)
            .unwrap();
        assert_eq!(emu.fs_base, 0x7fff_0000_1000);
        // segment_fs offset
        let env = LinuxEnv::new();
        env.dispatch_userop(&mut emu, "segment_fs", &[0x2a0], 8)
            .unwrap();
        assert_eq!(emu.callother_result, 0x7fff_0000_1000 + 0x2a0);
        // set_tid_address
        let tid_slot = 0x403000u64;
        emu.state
            .page_map
            .map_region(tid_slot, 0x1000, crate::pcode::page_map::prot::RW, true);
        let tid_slot_bytes = [0xA5, 0x5A, 0xC3, 0x3C, 0x11, 0x22, 0x33, 0x44];
        let ram = emu.state.ram_space();
        emu.state
            .write_ram_unwatched(tid_slot, &tid_slot_bytes)
            .unwrap();
        emu.write_register_u64("RDI", tid_slot).unwrap();
        crate::os::linux::syscall::SysSetTidAddress
            .run(&mut emu)
            .unwrap();
        assert_eq!(emu.clear_child_tid, tid_slot);
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 1000);
        assert_eq!(
            emu.state
                .read_space(ram, tid_slot, tid_slot_bytes.len())
                .unwrap(),
            tid_slot_bytes,
            "set_tid_address must only register clear_child_tid"
        );
    }

    #[test]
    fn strcmp_and_snprintf_hle() {
        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);
        emu.state.write_ram_unwatched(base, b"abc\0xyz\0").unwrap();
        // strcmp("abc","abc") == 0
        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", base).unwrap();
        Strcmp.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 0);
        // strcmp("abc","xyz") < 0
        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", base + 4).unwrap();
        Strcmp.run(&mut emu).unwrap();
        assert!((emu.read_register_u64("RAX").unwrap() as i64) < 0);

        // snprintf(buf, 16, "n=%d", 7)
        let buf = base + 0x100;
        let fmt = base + 0x200;
        emu.state.write_ram_unwatched(fmt, b"n=%d\0").unwrap();
        emu.write_register_u64("RDI", buf).unwrap();
        emu.write_register_u64("RSI", 16).unwrap();
        emu.write_register_u64("RDX", fmt).unwrap();
        emu.write_register_u64("RCX", 7).unwrap(); // arg3
        Snprintf.run(&mut emu).unwrap();
        let got = read_string(&mut emu, buf).unwrap();
        assert_eq!(got, "n=7");
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 3);
    }

    #[test]
    fn fortified_libc_chk_handlers_match_argument_order_and_check_bounds() {
        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);
        let src = base;
        let dst = base + 0x100;
        let fmt = base + 0x200;
        emu.state.write_ram_unwatched(src, b"hi\0").unwrap();
        emu.state.write_ram_unwatched(fmt, b"a=%d\0").unwrap();

        // __printf_chk(1, "a=%d", 5)
        emu.write_register_u64("RDI", 1).unwrap();
        emu.write_register_u64("RSI", fmt).unwrap();
        emu.write_register_u64("RDX", 5).unwrap();
        PrintfChk.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 3);
        assert_eq!(emu.vfs.files[&1].content.as_slice(), b"a=5");

        // __sprintf_chk(dst, 1, 8, "a=%d", 9)
        emu.write_register_u64("RDI", dst).unwrap();
        emu.write_register_u64("RSI", 1).unwrap();
        emu.write_register_u64("RDX", 8).unwrap();
        emu.write_register_u64("RCX", fmt).unwrap();
        emu.write_register_u64("R8", 9).unwrap();
        SprintfChk.run(&mut emu).unwrap();
        assert_eq!(read_string(&mut emu, dst).unwrap(), "a=9");
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 3);

        // __memcpy_chk(dst, src, 3, 4) succeeds; dstlen 2 fails.
        emu.write_register_u64("RDI", dst).unwrap();
        emu.write_register_u64("RSI", src).unwrap();
        emu.write_register_u64("RDX", 3).unwrap();
        emu.write_register_u64("RCX", 4).unwrap();
        MemcpyChk.run(&mut emu).unwrap();
        assert_eq!(read_string(&mut emu, dst).unwrap(), "hi");
        emu.write_register_u64("RCX", 2).unwrap();
        assert!(MemcpyChk.run(&mut emu).is_err());

        // __memset_chk(dst, 'z', 3, 4)
        emu.write_register_u64("RDI", dst).unwrap();
        emu.write_register_u64("RSI", u64::from(b'z')).unwrap();
        emu.write_register_u64("RDX", 3).unwrap();
        emu.write_register_u64("RCX", 4).unwrap();
        MemsetChk.run(&mut emu).unwrap();
        let ram = emu.state.ram_space();
        assert_eq!(emu.state.read_space(ram, dst, 3).unwrap(), b"zzz");

        // __strcpy_chk(dst, src, 4) and __strcat_chk(dst, src, 8)
        emu.write_register_u64("RDI", dst).unwrap();
        emu.write_register_u64("RSI", src).unwrap();
        emu.write_register_u64("RDX", 4).unwrap();
        StrcpyChk.run(&mut emu).unwrap();
        assert_eq!(read_string(&mut emu, dst).unwrap(), "hi");
        emu.write_register_u64("RDX", 8).unwrap();
        StrcatChk.run(&mut emu).unwrap();
        assert_eq!(read_string(&mut emu, dst).unwrap(), "hihi");
        emu.write_register_u64("RDX", 6).unwrap();
        assert!(StrcatChk.run(&mut emu).is_err());

        // __strncpy_chk(dst, src, 5, 8) zero-pads after NUL.
        emu.write_register_u64("RDI", dst).unwrap();
        emu.write_register_u64("RSI", src).unwrap();
        emu.write_register_u64("RDX", 5).unwrap();
        emu.write_register_u64("RCX", 8).unwrap();
        StrncpyChk.run(&mut emu).unwrap();
        assert_eq!(emu.state.read_space(ram, dst, 5).unwrap(), b"hi\0\0\0");
    }

    #[test]
    fn snprintf_chk_reads_fmt_after_flag_and_slen_and_truncates() {
        use crate::os::OsEnvironment;
        let env = super::super::LinuxEnv::new();

        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);
        let buf = base + 0x100;
        let fmt = base + 0x200;
        emu.state.write_ram_unwatched(fmt, b"n%d\0").unwrap();
        // __snprintf_chk(buf, 17, 1, 32, "n%d", 1)
        emu.write_register_u64("RDI", buf).unwrap();
        emu.write_register_u64("RSI", 17).unwrap();
        emu.write_register_u64("RDX", 1).unwrap(); // flag
        emu.write_register_u64("RCX", 32).unwrap(); // slen
        emu.write_register_u64("R8", fmt).unwrap(); // fmt
        emu.write_register_u64("R9", 1).unwrap(); // arg5
        env.dispatch_hle(&mut emu, "__snprintf_chk").unwrap();
        assert_eq!(read_string(&mut emu, buf).unwrap(), "n1");
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 2);

        // Truncation: maxlen=4 over "abcdef" (len 6) writes "abc\0" and returns 6.
        let fmt2 = base + 0x240;
        emu.state.write_ram_unwatched(fmt2, b"abcdef\0").unwrap();
        emu.write_register_u64("RDI", buf).unwrap();
        emu.write_register_u64("RSI", 4).unwrap();
        emu.write_register_u64("RDX", 1).unwrap();
        emu.write_register_u64("RCX", 32).unwrap();
        emu.write_register_u64("R8", fmt2).unwrap();
        env.dispatch_hle(&mut emu, "__snprintf_chk").unwrap();
        assert_eq!(read_string(&mut emu, buf).unwrap(), "abc");
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 6);
    }

    #[test]
    fn getline_reads_stdin_line_by_line_then_reports_eof() {
        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);

        // A minimal stand-in for musl's FILE: only the fd field, at the
        // literal offset (not `MUSL_FILE_FD_OFFSET`, deliberately -- using
        // the production constant to build the fixture would make the test
        // pass no matter what that constant is changed to, checking nothing)
        // the real `fileno`/`fileno_unlocked` disassembly confirmed:
        // `mov e_x, dword ptr [f + 0x78]`, identically in Homebrew's
        // `musl-cross` 0.9.11 and Zig's own bundled musl.
        let stream = base;
        const REAL_MUSL_FILE_FD_OFFSET: u64 = 0x78;
        // Poisoned first: a freshly mapped region reads as zero, which is
        // also a valid fd (stdin) -- reading the fd at the WRONG offset would
        // silently see that same zero and this test would pass no matter
        // where `Getline` actually reads from. 0xFF bytes make a wrong-offset
        // read come back negative (an invalid fd), which `Getline` itself
        // then rejects -- turning a wrong offset into a visible failure.
        emu.state
            .write_ram_unwatched(stream, &[0xFFu8; 0x200])
            .unwrap();
        emu.state
            .write_ram_unwatched(
                stream + REAL_MUSL_FILE_FD_OFFSET,
                &0i32.to_le_bytes(), // fd 0 == stdin
            )
            .unwrap();
        let lineptr_slot = base + 0x100;
        let n_slot = base + 0x108;
        emu.seed_stdin(b"hello\nworld");

        let call = |emu: &mut Emulator| -> (i64, u64) {
            emu.write_register_u64("RDI", lineptr_slot).unwrap();
            emu.write_register_u64("RSI", n_slot).unwrap();
            emu.write_register_u64("RDX", stream).unwrap();
            Getline.run(emu).unwrap();
            let ret = emu.read_register_u64("RAX").unwrap() as i64;
            let ptr_bytes = emu
                .state
                .read_space(emu.state.ram_space(), lineptr_slot, 8)
                .unwrap();
            (ret, u64::from_le_bytes(ptr_bytes.try_into().unwrap()))
        };

        // First call: up to and including the '\n'.
        let (ret, ptr) = call(&mut emu);
        assert_eq!(ret, 6, "\"hello\\n\" is 6 bytes");
        assert_eq!(read_string(&mut emu, ptr).unwrap(), "hello\n");

        // Second call: the rest, with no trailing delimiter -- still a
        // successful read, matching real getline on the final unterminated
        // line of a stream.
        let (ret, ptr) = call(&mut emu);
        assert_eq!(ret, 5, "\"world\" with no newline is 5 bytes");
        assert_eq!(read_string(&mut emu, ptr).unwrap(), "world");

        // Third call: true EOF, nothing read at all.
        let (ret, _ptr) = call(&mut emu);
        assert_eq!(ret, -1);
    }

    #[test]
    fn libc_read_preserves_cursor_on_fault_and_commits_partial_crossing() {
        let mut emu = tiny_emu();
        let ram = emu.state.ram_space();
        let ro_page = 0x5000_0000u64;
        let rw_page = 0x5100_0000u64;
        emu.state
            .page_map
            .map_region(ro_page, 0x1000, crate::pcode::page_map::prot::READ, true);
        emu.state
            .page_map
            .map_region(rw_page, 0x1000, crate::pcode::page_map::prot::RW, true);

        let fd = emu.vfs.open("libc_cross.txt", b"0123456789".to_vec());
        assert_eq!(libc_read(&mut emu, fd, ro_page, 10), -1);
        assert_eq!(libc_read(&mut emu, fd, 0, 10), -1);
        assert_eq!(emu.vfs.files[&fd].cursor, 0);

        let partial = rw_page + 0x1000 - 4;
        assert_eq!(libc_read(&mut emu, fd, partial, 10), 4);
        assert_eq!(emu.vfs.files[&fd].cursor, 4);
        assert_eq!(emu.state.read_space(ram, partial, 4).unwrap(), b"0123");

        assert_eq!(libc_read(&mut emu, fd, rw_page, 10), 6);
        assert_eq!(emu.state.read_space(ram, rw_page, 6).unwrap(), b"456789");
        assert!(emu.vfs.files[&fd].eof);
    }

    #[test]
    fn libc_read_fd0_fault_preserves_stdin_and_marks_taint_only_when_transferred() {
        let mut emu = tiny_emu();
        emu.set_shadow_mode(crate::observe::ShadowMode::Taint);
        emu.seed_stdin(b"hello");
        let ro_page = 0x5000_0000u64;
        let rw_page = 0x5100_0000u64;
        emu.state
            .page_map
            .map_region(ro_page, 0x1000, crate::pcode::page_map::prot::READ, true);
        emu.state
            .page_map
            .map_region(rw_page, 0x1000, crate::pcode::page_map::prot::RW, true);

        assert_eq!(libc_read(&mut emu, 0, ro_page, 5), -1);
        assert_eq!(emu.stdin_buffer.as_deref(), Some(b"hello".as_slice()));
        assert!(emu.taint.is_empty());

        assert_eq!(libc_read(&mut emu, 0, rw_page, 5), 5);
        assert_eq!(
            emu.state
                .read_space(emu.state.ram_space(), rw_page, 5)
                .unwrap(),
            b"hello"
        );
        assert_eq!(emu.taint.sources().len(), 1);
        assert_eq!(emu.taint.sources()[0].label, "read");
        assert_eq!(emu.taint.sources()[0].len, 5);
    }

    /// The libc entry point shares the syscall's copy-out, so a host stdin
    /// failure is `-1` there too, never a 0 that reads as end-of-file.
    #[test]
    fn libc_read_host_stdin_error_is_minus_one_not_eof() {
        struct Broken;
        impl std::io::Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("host stdin is gone"))
            }
        }
        let mut emu = tiny_emu();
        emu.host_stdin = true;
        emu.set_host_stdin_reader(Box::new(Broken));
        let buf = emu.heap_alloc(8).unwrap();
        emu.state.write_ram_unwatched(buf, b"UNTOUCHD").unwrap();

        assert_eq!(libc_read(&mut emu, 0, buf, 8), -1);
        assert_eq!(
            emu.state.read_space(emu.state.ram_space(), buf, 8).unwrap(),
            b"UNTOUCHD"
        );
        assert!(emu.stdin_buffer.is_none());
        assert_eq!(emu.symbolic_stdin_bytes, 0);
    }

    #[test]
    fn symbolic_strcmp_strlen_and_strcpy_carry_shadow_and_models() {
        let mut emu = tiny_emu();
        let base = text_region(&mut emu);
        put(&mut emu, base, b"abc\0");
        put(&mut emu, base + 0x20, b"axc\0");
        emu.set_shadow_mode(ShadowMode::Symbolic);
        assert_eq!(emu.symbolize_range(base, 3, "stdin"), 3);
        let return_reg = emu.arch.cc.return_reg();
        let (reg_space, reg_off, _) = emu.register_location(return_reg).unwrap();

        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", base + 0x20).unwrap();
        Strcmp.run(&mut emu).unwrap();
        let ret_node = emu
            .state
            .get_shadow_memory(reg_space, reg_off)
            .expect("strcmp return must be symbolic");
        let ret_expr = emu.solver.nodes().get(&ret_node).unwrap().clone();
        let width = u32::from(emu.arch.pointer_size) * 8;
        emu.solver.clear_assertions();
        emu.solver
            .try_assert(SymExpr::new_eq(ret_expr, SymExpr::new_const(0, width)))
            .unwrap();
        assert!(matches!(
            emu.solver.check_sat_with_oracle(None, &[]),
            Ok(fission_solver::SatResult::Sat)
        ));
        let second_var = emu
            .state
            .get_shadow_memory(emu.state.ram_space(), base + 1)
            .expect("second stdin byte");
        assert_eq!(
            emu.solver.get_value(second_var),
            Some(u64::from(b'x')),
            "equality forces the differing byte to 'x'"
        );

        // strlen over a two-byte symbolic string.
        put(&mut emu, base + 0x40, b"AB\0");
        assert_eq!(emu.symbolize_range(base + 0x40, 2, "stdin"), 2);
        emu.write_register_u64("RDI", base + 0x40).unwrap();
        Strlen.run(&mut emu).unwrap();
        let len_node = emu
            .state
            .get_shadow_memory(reg_space, reg_off)
            .expect("strlen return must be symbolic");
        let len_expr = emu.solver.nodes().get(&len_node).unwrap().clone();
        emu.solver.clear_assertions();
        emu.solver
            .try_assert(SymExpr::new_eq(len_expr, SymExpr::new_const(1, width)))
            .unwrap();
        assert!(matches!(
            emu.solver.check_sat_with_oracle(None, &[]),
            Ok(fission_solver::SatResult::Sat)
        ));

        // strcpy copies per-byte shadow with the data.
        let dest = base + 0x80;
        emu.write_register_u64("RDI", dest).unwrap();
        emu.write_register_u64("RSI", base + 0x40).unwrap();
        Strcpy.run(&mut emu).unwrap();
        let ram = emu.state.ram_space();
        assert_eq!(
            emu.state.get_shadow_memory(ram, dest),
            Some(
                emu.state
                    .get_shadow_memory(ram, base + 0x40)
                    .expect("source shadow")
            )
        );
        assert!(emu.state.get_shadow_memory(ram, dest).is_some());
    }
}
