//! The C library's standard streams for a Linux guest.
//!
//! `stdin`, `stdout` and `stderr` are not functions: they are data objects the
//! program reads (`fprintf(stderr, ...)` loads the `FILE *` out of the
//! variable first). A dynamically linked program reaches them through a GOT
//! slot (`R_X86_64_GLOB_DAT`) holding the address of the variable, so binding
//! the slot to an HLE trampoline sends the load into unmapped memory.
//!
//! Instead the three `FILE` objects and the three variables that point at
//! them live in one guest-heap block, allocated at image setup. The
//! `stdin`/`stdout`/`stderr` imports are bound to the variables, and the
//! `_IO_2_1_std{in,out,err}_` imports (the `FILE`s themselves) to the objects.
//! A stub identifies a stream by comparing the `FILE *` with the block, which
//! is how [`LinuxStdio::file_fd`] maps it to descriptor 0, 1 or 2.
//!
//! Streams a program opens itself (`fopen`) are not modelled here: a `FILE *`
//! that is not one of the three is refused with `EBADF`.
use crate::core::Emulator;
use crate::os::env::HleResult;
use crate::os::linux::libc::{fail, format_printf, read_string};
use crate::os::linux::{guest_bytes, guest_load, guest_word};
use crate::os::procedure::SimProcedure;
use anyhow::Result;

const EBADF: i32 = 9;
const EFBIG: i32 = 27;
/// Largest single `fwrite` the stub performs; the size is the guest's.
const MAX_FWRITE: u64 = 1 << 24;

/// Bytes reserved per `FILE` object (glibc's `struct _IO_FILE` is 216).
const FILE_STRIDE: u64 = 0x100;
/// Offset of `_flags` in glibc's `struct _IO_FILE`.
const FILE_FLAGS_OFFSET: u64 = 0;
/// Offset of `_fileno` in glibc's `struct _IO_FILE` on LP64.
const FILE_FILENO_OFFSET_64: u64 = 0x70;
/// Same field on ILP32 (pointers are half as wide).
const FILE_FILENO_OFFSET_32: u64 = 0x38;
/// `_IO_MAGIC`: the high half of `_flags` in every valid glibc stream.
const IO_MAGIC: u32 = 0xFBAD_0000;
/// Start of the `FILE` objects: after the three pointer cells, 0x40-aligned.
const FILES_OFFSET: u64 = 0x40;
const BLOCK_SIZE: u64 = FILES_OFFSET + 3 * FILE_STRIDE;

const STREAM_VARIABLES: [&str; 3] = ["stdin", "stdout", "stderr"];
const STREAM_OBJECTS: [&str; 3] = ["_IO_2_1_stdin_", "_IO_2_1_stdout_", "_IO_2_1_stderr_"];

pub struct LinuxStdio;

impl LinuxStdio {
    /// The block holding the standard streams, allocated on first use.
    fn block(emu: &mut Emulator) -> Result<u64> {
        if let Some(block) = emu.stdio_block {
            return Ok(block);
        }
        let block = emu.heap_alloc(BLOCK_SIZE)?;
        let ptr = usize::from(emu.arch.pointer_size);
        let fileno_at = if ptr == 4 {
            FILE_FILENO_OFFSET_32
        } else {
            FILE_FILENO_OFFSET_64
        };
        for fd in 0..3u64 {
            let file = block + FILES_OFFSET + fd * FILE_STRIDE;
            let cell = guest_word(emu, file);
            emu.state.write_ram_unwatched(block + fd * 8, &cell)?;
            let flags = guest_bytes(emu, u64::from(IO_MAGIC), 4);
            emu.state
                .write_ram_unwatched(file + FILE_FLAGS_OFFSET, &flags)?;
            let fileno = guest_bytes(emu, fd, 4);
            emu.state.write_ram_unwatched(file + fileno_at, &fileno)?;
        }
        emu.stdio_block = Some(block);
        Ok(block)
    }

    /// Descriptor behind a `FILE *`: 0, 1 or 2 for the standard streams,
    /// `None` for anything else.
    pub fn file_fd(emu: &Emulator, file_ptr: u64) -> Option<u64> {
        let block = emu.stdio_block?;
        let first = block + FILES_OFFSET;
        let offset = file_ptr.checked_sub(first)?;
        (offset % FILE_STRIDE == 0 && offset / FILE_STRIDE < 3).then(|| offset / FILE_STRIDE)
    }

    /// Bind the `stdin`/`stdout`/`stderr` (and `_IO_2_1_std*_`) data imports
    /// of the main image to the standard-stream block.
    ///
    /// A slot that already holds a real address (a library really mapped, or
    /// the interpreter filling it) is left alone; only what the import
    /// patching left as an HLE trampoline or lazy marker is rewritten. Any
    /// other data import stays as it was: a read through it faults, and the
    /// run stops there rather than reading a made-up value.
    pub fn bind_data_imports(emu: &mut Emulator) -> Result<()> {
        let binary = emu.binary.clone();
        if !binary.format.starts_with("ELF") {
            return Ok(());
        }
        if crate::os::linux::dynlink::should_skip_got_hle(&binary) {
            return Ok(());
        }
        let ptr = usize::from(emu.arch.pointer_size);
        let ram = emu.state.ram_space();
        for (&slot, name) in &binary.inner().iat_symbols {
            let bare = name
                .split('@')
                .next()
                .unwrap_or(name)
                .split('!')
                .next_back()
                .unwrap_or(name);
            let found = (0..3).find_map(|fd| {
                if STREAM_VARIABLES[fd] == bare {
                    Some((fd, false))
                } else if STREAM_OBJECTS[fd] == bare {
                    Some((fd, true))
                } else {
                    None
                }
            });
            let Some((fd, is_object)) = found else {
                continue;
            };
            let current = emu.state.read_space(ram, slot, ptr)?;
            let current = guest_load(emu, &current);
            if crate::os::linux::dynlink::is_bound_got_slot(&emu.state, &binary, current) {
                continue;
            }
            let block = Self::block(emu)?;
            let address = if is_object {
                block + FILES_OFFSET + fd as u64 * FILE_STRIDE
            } else {
                block + fd as u64 * 8
            };
            let bytes = guest_word(emu, address);
            emu.state.write_ram_unwatched(slot, &bytes[..ptr])?;
        }
        Ok(())
    }
}

/// Descriptor behind the `FILE *` in argument `arg`, or EBADF to the guest.
fn stream_fd(emu: &mut Emulator, arg: usize) -> Result<std::result::Result<u64, HleResult>> {
    let file = emu.read_arg(arg)?;
    match LinuxStdio::file_fd(emu, file) {
        Some(fd) => Ok(Ok(fd)),
        None => {
            tracing::warn!("stdio: unknown FILE * 0x{file:X} (returning EBADF)");
            Ok(Err(fail(emu, EBADF)?))
        }
    }
}

struct StdinReader {
    pushed: Option<u8>,
}

impl StdinReader {
    fn new() -> Self {
        Self { pushed: None }
    }

    fn next(&mut self, emu: &mut Emulator) -> Option<u8> {
        if let Some(b) = self.pushed.take() {
            return Some(b);
        }
        emu.guest_stdin(1).into_iter().next()
    }

    fn unread(&mut self, b: u8) {
        self.pushed = Some(b);
    }

    fn finish(self, emu: &mut Emulator) {
        if let Some(b) = self.pushed {
            match emu.stdin_buffer.as_mut() {
                Some(buf) => buf.insert(0, b),
                None => emu.stdin_buffer = Some(vec![b]),
            }
        }
    }
}

/// `int getchar(void)`
pub struct Getchar;
impl SimProcedure for Getchar {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let ret = match emu.guest_stdin(1).into_iter().next() {
            Some(b) => u64::from(b),
            None => (-1i64) as u64,
        };
        emu.write_return_val(ret)?;
        Ok(HleResult::Continue)
    }
}

/// `char *fgets(char *s, int size, FILE *stream)`
pub struct Fgets;
impl SimProcedure for Fgets {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let buf = emu.read_arg(0)?;
        let size = emu.read_arg(1)? as u32 as i32;
        let file = emu.read_arg(2)?;
        let Some(fd) = LinuxStdio::file_fd(emu, file) else {
            emu.set_errno(EBADF)?;
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        };
        if size <= 0 || buf == 0 {
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        let max_bytes = (size - 1) as usize;
        let mut out = Vec::with_capacity(max_bytes.min(256));
        while out.len() < max_bytes {
            let next = if fd == 0 {
                emu.guest_stdin(1).into_iter().next()
            } else {
                emu.vfs.read(fd, 1).ok().and_then(|v| v.into_iter().next())
            };
            let Some(b) = next else {
                break;
            };
            out.push(b);
            if b == b'\n' {
                break;
            }
        }
        if out.is_empty() && size > 1 {
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        out.push(0);
        emu.hle_write(buf, &out)?;
        emu.write_return_val(buf)?;
        Ok(HleResult::Continue)
    }
}

/// `char *gets(char *s)` — reads stdin up to newline (discarded) or EOF.
pub struct Gets;
impl SimProcedure for Gets {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let buf = emu.read_arg(0)?;
        if buf == 0 {
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        const MAX_GETS: usize = 1 << 20;
        let mut out = Vec::new();
        let mut saw_any = false;
        while out.len() < MAX_GETS {
            let Some(b) = emu.guest_stdin(1).into_iter().next() else {
                break;
            };
            saw_any = true;
            if b == b'\n' {
                break;
            }
            out.push(b);
        }
        if !saw_any {
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        out.push(0);
        emu.hle_write(buf, &out)?;
        emu.write_return_val(buf)?;
        Ok(HleResult::Continue)
    }
}

/// `int scanf(const char *fmt, ...)` (and `__isoc99_scanf`, `__isoc23_scanf`).
pub struct Scanf;
impl SimProcedure for Scanf {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fmt_addr = emu.read_arg(0)?;
        let fmt = read_string(emu, fmt_addr)?;
        let bytes = fmt.as_bytes();
        let mut reader = StdinReader::new();
        let mut fi = 0usize;
        let mut arg_idx = 1usize;
        let mut assigned = 0u64;
        let mut hit_eof_before_match = false;
        let ptr_size = usize::from(emu.arch.pointer_size);

        while fi < bytes.len() {
            if bytes[fi].is_ascii_whitespace() {
                while fi < bytes.len() && bytes[fi].is_ascii_whitespace() {
                    fi += 1;
                }
                while let Some(b) = reader.next(emu) {
                    if !b.is_ascii_whitespace() {
                        reader.unread(b);
                        break;
                    }
                }
                continue;
            }
            if bytes[fi] != b'%' {
                let Some(b) = reader.next(emu) else {
                    if assigned == 0 {
                        hit_eof_before_match = true;
                    }
                    break;
                };
                if b != bytes[fi] {
                    reader.unread(b);
                    break;
                }
                fi += 1;
                continue;
            }
            fi += 1;
            if fi >= bytes.len() {
                break;
            }
            let suppress = bytes[fi] == b'*';
            if suppress {
                fi += 1;
            }
            let mut width = usize::MAX;
            let w_start = fi;
            while fi < bytes.len() && bytes[fi].is_ascii_digit() {
                fi += 1;
            }
            if fi > w_start {
                if let Ok(w) = std::str::from_utf8(&bytes[w_start..fi])
                    .unwrap_or("")
                    .parse::<usize>()
                {
                    width = w;
                }
            }
            let mut len_mod = 0i8; // -2=hh, -1=h, 0=int, 1=l, 2=ll
            if fi < bytes.len() {
                if bytes[fi] == b'h' {
                    len_mod -= 1;
                    fi += 1;
                    if fi < bytes.len() && bytes[fi] == b'h' {
                        len_mod -= 1;
                        fi += 1;
                    }
                } else if bytes[fi] == b'l' {
                    len_mod += 1;
                    fi += 1;
                    if fi < bytes.len() && bytes[fi] == b'l' {
                        len_mod += 1;
                        fi += 1;
                    }
                }
            }
            if fi >= bytes.len() {
                break;
            }
            let conv = bytes[fi];
            fi += 1;
            if conv == b'%' {
                let Some(b) = reader.next(emu) else {
                    if assigned == 0 {
                        hit_eof_before_match = true;
                    }
                    break;
                };
                if b != b'%' {
                    reader.unread(b);
                    break;
                }
                continue;
            }
            if conv != b'c' {
                while let Some(b) = reader.next(emu) {
                    if !b.is_ascii_whitespace() {
                        reader.unread(b);
                        break;
                    }
                }
            }
            let mut tok = Vec::new();
            let int_width = match len_mod {
                ..=-2 => 1,
                -1 => 2,
                0 => 4,
                1 => ptr_size,
                _ => 8,
            };
            match conv {
                b'd' | b'i' | b'u' | b'x' | b'X' => {
                    let is_hex = matches!(conv, b'x' | b'X');
                    let mut read_any = false;
                    while tok.len() < width {
                        let Some(b) = reader.next(emu) else {
                            break;
                        };
                        read_any = true;
                        let ok = if tok.is_empty() && matches!(b, b'+' | b'-') {
                            true
                        } else if is_hex {
                            b.is_ascii_hexdigit()
                        } else if conv == b'i'
                            && tok.len() == 1
                            && tok[0] == b'0'
                            && matches!(b, b'x' | b'X')
                        {
                            true
                        } else {
                            b.is_ascii_digit()
                        };
                        if !ok {
                            reader.unread(b);
                            break;
                        }
                        tok.push(b);
                    }
                    if tok.is_empty() {
                        if !read_any && assigned == 0 {
                            hit_eof_before_match = true;
                        }
                        break;
                    }
                    let s = String::from_utf8_lossy(&tok);
                    let parsed = if is_hex {
                        u64::from_str_radix(s.trim_start_matches('+'), 16).ok()
                    } else if conv == b'u' {
                        s.parse::<u64>().ok()
                    } else if conv == b'i' {
                        if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                            u64::from_str_radix(rest, 16).ok()
                        } else {
                            s.parse::<i64>().ok().map(|v| v as u64)
                        }
                    } else {
                        s.parse::<i64>().ok().map(|v| v as u64)
                    };
                    let Some(val) = parsed else {
                        break;
                    };
                    if !suppress {
                        let dst = emu.read_arg(arg_idx)?;
                        arg_idx += 1;
                        if dst == 0 {
                            break;
                        }
                        emu.hle_write(dst, &val.to_le_bytes()[..int_width])?;
                        assigned += 1;
                    }
                }
                b's' => {
                    let mut read_any = false;
                    while tok.len() < width {
                        let Some(b) = reader.next(emu) else {
                            break;
                        };
                        read_any = true;
                        if b.is_ascii_whitespace() {
                            reader.unread(b);
                            break;
                        }
                        tok.push(b);
                    }
                    if tok.is_empty() {
                        if !read_any && assigned == 0 {
                            hit_eof_before_match = true;
                        }
                        break;
                    }
                    if !suppress {
                        let dst = emu.read_arg(arg_idx)?;
                        arg_idx += 1;
                        if dst == 0 {
                            break;
                        }
                        tok.push(0);
                        emu.hle_write(dst, &tok)?;
                        assigned += 1;
                    }
                }
                b'c' => {
                    let take = if width == usize::MAX { 1 } else { width };
                    while tok.len() < take {
                        let Some(b) = reader.next(emu) else {
                            break;
                        };
                        tok.push(b);
                    }
                    if tok.is_empty() {
                        if assigned == 0 {
                            hit_eof_before_match = true;
                        }
                        break;
                    }
                    if !suppress {
                        let dst = emu.read_arg(arg_idx)?;
                        arg_idx += 1;
                        if dst == 0 {
                            break;
                        }
                        emu.hle_write(dst, &tok)?;
                        assigned += 1;
                    }
                }
                _ => break,
            }
        }

        reader.finish(emu);
        let ret = if hit_eof_before_match {
            (-1i64) as u64
        } else {
            assigned
        };
        emu.write_return_val(ret)?;
        Ok(HleResult::Continue)
    }
}

/// Write to a standard output stream (1 or 2). Standard input is not
/// writable.
fn write_stream(emu: &mut Emulator, fd: u64, bytes: &[u8]) -> Option<usize> {
    if fd == 0 {
        return None;
    }
    emu.guest_write(fd, bytes).ok()
}

/// `int fprintf(FILE *stream, const char *format, ...)`
pub struct Fprintf;
impl SimProcedure for Fprintf {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = match stream_fd(emu, 0)? {
            Ok(fd) => fd,
            Err(done) => return Ok(done),
        };
        let fmt_addr = emu.read_arg(1)?;
        let fmt = read_string(emu, fmt_addr)?;
        let out = format_printf(emu, &fmt, 2)?;
        match write_stream(emu, fd, out.as_bytes()) {
            Some(n) => {
                tracing::info!("SimProcedure: fprintf(fd {fd}) => {:?}", out);
                emu.write_return_val(n as u64)?;
                Ok(HleResult::Continue)
            }
            None => fail(emu, EBADF),
        }
    }
}

/// `size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream)`
///
/// Returns the number of whole items written.
pub struct Fwrite;
impl SimProcedure for Fwrite {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let buf = emu.read_arg(0)?;
        let size = emu.read_arg(1)?;
        let count = emu.read_arg(2)?;
        let fd = match stream_fd(emu, 3) {
            Ok(Ok(fd)) => fd,
            Ok(Err(_)) => {
                // fwrite reports failure as a short count (0), with errno set.
                emu.write_return_val(0)?;
                return Ok(HleResult::Continue);
            }
            Err(e) => return Err(e),
        };
        if size == 0 || count == 0 {
            emu.write_return_val(0)?;
            return Ok(HleResult::Continue);
        }
        let total = match size.checked_mul(count) {
            Some(total) if total <= MAX_FWRITE => total,
            _ => {
                emu.set_errno(EFBIG)?;
                emu.write_return_val(0)?;
                return Ok(HleResult::Continue);
            }
        };
        let bytes = emu
            .state
            .read_space(emu.state.ram_space(), buf, total as usize)?;
        let items = match write_stream(emu, fd, &bytes) {
            Some(n) => n as u64 / size,
            None => {
                emu.set_errno(EBADF)?;
                0
            }
        };
        tracing::info!("SimProcedure: fwrite(fd {fd}, {size} x {count}) -> {items}");
        emu.write_return_val(items)?;
        Ok(HleResult::Continue)
    }
}

/// `int fputs(const char *s, FILE *stream)`: writes `s` without its NUL
/// terminator and returns a non-negative count (or `EOF`).
pub struct Fputs;
impl SimProcedure for Fputs {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let s_addr = emu.read_arg(0)?;
        let fd = match stream_fd(emu, 1)? {
            Ok(fd) => fd,
            Err(done) => return Ok(done),
        };
        let s = read_string(emu, s_addr)?;
        match write_stream(emu, fd, s.as_bytes()) {
            Some(n) => {
                emu.write_return_val(n as u64)?;
                Ok(HleResult::Continue)
            }
            None => fail(emu, EBADF),
        }
    }
}

/// `int putc(int c, FILE *stream)` and `int fputc(int c, FILE *stream)`:
/// write `c` converted to `unsigned char`, return it (or `EOF`).
pub struct Fputc;
impl SimProcedure for Fputc {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let byte = (emu.read_arg(0)? & 0xFF) as u8;
        let fd = match stream_fd(emu, 1)? {
            Ok(fd) => fd,
            Err(done) => return Ok(done),
        };
        match write_stream(emu, fd, &[byte]) {
            Some(1) => {
                emu.write_return_val(u64::from(byte))?;
                Ok(HleResult::Continue)
            }
            _ => fail(emu, EBADF),
        }
    }
}

/// `int fflush(FILE *stream)`: output is never buffered, so there is nothing
/// to flush.
pub struct Fflush;
impl SimProcedure for Fflush {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        emu.write_return_val(0)?;
        Ok(HleResult::Continue)
    }
}

/// `void perror(const char *s)`: `"<s>: <strerror(errno)>\n"` on standard
/// error (just the message when `s` is NULL or empty).
pub struct Perror;
impl SimProcedure for Perror {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let prefix_addr = emu.read_arg(0)?;
        let prefix = if prefix_addr == 0 {
            String::new()
        } else {
            read_string(emu, prefix_addr)?
        };
        let errno_at = emu.errno_address()?;
        let raw = emu.state.read_space(emu.state.ram_space(), errno_at, 4)?;
        let errno = guest_load(emu, &raw) as i32;
        let mut line = String::new();
        if !prefix.is_empty() {
            line.push_str(&prefix);
            line.push_str(": ");
        }
        line.push_str(&strerror(errno));
        line.push('\n');
        emu.guest_stderr(line.as_bytes());
        Ok(HleResult::Continue)
    }
}

/// glibc's `strerror` text for the errnos the guest-visible stubs set (Linux
/// `errno-base.h` / `errno.h` numbering, `strerror(3)` wording).
pub(crate) fn strerror(errno: i32) -> String {
    match errno {
        1 => "Operation not permitted",
        2 => "No such file or directory",
        4 => "Interrupted system call",
        5 => "Input/output error",
        9 => "Bad file descriptor",
        12 => "Cannot allocate memory",
        13 => "Permission denied",
        17 => "File exists",
        20 => "Not a directory",
        21 => "Is a directory",
        22 => "Invalid argument",
        24 => "Too many open files",
        25 => "Inappropriate ioctl for device",
        27 => "File too large",
        28 => "No space left on device",
        36 => "File name too long",
        0 => "Success",
        n => return format!("Unknown error {n}"),
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MachineState;
    use crate::arch::ArchInfo;
    use crate::os::LinuxEnv;
    use fission_loader::loader::LoadedBinary;
    use fission_sleigh::runtime::RuntimeSleighFrontend;
    use std::path::PathBuf;

    fn emu_for(fixture: &str, with_image: bool) -> Emulator {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(fixture);
        let binary = LoadedBinary::from_file(&path).expect("fixture");
        let mut state = MachineState::new();
        let image = crate::os::linux::loader::load_elf(&mut state, &binary).unwrap();
        let spec = binary.load_spec().expect("load_spec").clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&spec)
            .unwrap()
            .remove(0);
        let arch =
            ArchInfo::from_language_id(spec.pair.language_id.as_str(), Some(&binary)).unwrap();
        let mut emu =
            Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).unwrap();
        emu.set_host_stdout_echo(false);
        if with_image {
            emu.apply_linux_image(image).unwrap();
        }
        emu
    }

    fn tiny_emu() -> Emulator {
        emu_for("linux_x64_hello_sys.elf", false)
    }

    fn stream(emu: &mut Emulator, fd: u64) -> u64 {
        let block = LinuxStdio::block(emu).unwrap();
        block + FILES_OFFSET + fd * FILE_STRIDE
    }

    fn put(emu: &mut Emulator, at: u64, bytes: &[u8]) {
        emu.state.write_ram_unwatched(at, bytes).unwrap();
    }

    fn ret(emu: &mut Emulator) -> u64 {
        emu.read_register_u64("RAX").unwrap()
    }

    #[test]
    fn fprintf_stderr_lands_in_vfs_fd2() {
        let mut emu = tiny_emu();
        let file = stream(&mut emu, 2);
        let fmt = emu.heap_alloc(32).unwrap();
        put(&mut emu, fmt, b"err %d: %s\0");
        let word = emu.heap_alloc(16).unwrap();
        put(&mut emu, word, b"boom\0");
        emu.write_register_u64("RDI", file).unwrap();
        emu.write_register_u64("RSI", fmt).unwrap();
        emu.write_register_u64("RDX", 7).unwrap();
        emu.write_register_u64("RCX", word).unwrap();
        Fprintf.run(&mut emu).unwrap();
        assert_eq!(emu.guest_stderr_bytes(), b"err 7: boom");
        assert_eq!(ret(&mut emu), 11);
    }

    #[test]
    fn fwrite_counts_items_written() {
        let mut emu = tiny_emu();
        let file = stream(&mut emu, 2);
        let buf = emu.heap_alloc(32).unwrap();
        put(&mut emu, buf, b"abcdefghij");
        emu.write_register_u64("RDI", buf).unwrap();
        emu.write_register_u64("RSI", 5).unwrap();
        emu.write_register_u64("RDX", 2).unwrap();
        emu.write_register_u64("RCX", file).unwrap();
        Fwrite.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu), 2);
        assert_eq!(emu.guest_stderr_bytes(), b"abcdefghij");
        // A zero-sized item writes nothing and counts nothing.
        emu.write_register_u64("RSI", 0).unwrap();
        Fwrite.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu), 0);
        assert_eq!(emu.guest_stderr_bytes().len(), 10);
    }

    #[test]
    fn putc_and_fputc_write_one_byte_return_it() {
        for stub in [&Fputc as &dyn SimProcedure, &Fputc] {
            let mut emu = tiny_emu();
            let file = stream(&mut emu, 2);
            // The argument is an int: only the low byte is written.
            emu.write_register_u64("RDI", 0x1_0141).unwrap();
            emu.write_register_u64("RSI", file).unwrap();
            stub.run(&mut emu).unwrap();
            assert_eq!(ret(&mut emu), 0x41);
            assert_eq!(emu.guest_stderr_bytes(), b"A");
        }
    }

    #[test]
    fn fflush_returns_0() {
        let mut emu = tiny_emu();
        let file = stream(&mut emu, 1);
        emu.write_register_u64("RDI", file).unwrap();
        Fflush.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu), 0);
        emu.write_register_u64("RDI", 0).unwrap();
        Fflush.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu), 0);
    }

    #[test]
    fn perror_writes_prefix_colon_strerror_newline() {
        let mut emu = tiny_emu();
        let prefix = emu.heap_alloc(8).unwrap();
        put(&mut emu, prefix, b"x\0");
        emu.set_errno(36).unwrap();
        emu.write_register_u64("RDI", prefix).unwrap();
        Perror.run(&mut emu).unwrap();
        assert_eq!(emu.guest_stderr_bytes(), b"x: File name too long\n");
    }

    #[test]
    fn unknown_file_pointer_is_ebadf() {
        let mut emu = tiny_emu();
        LinuxStdio::block(&mut emu).unwrap();
        let bogus = emu.heap_alloc(16).unwrap();
        emu.write_register_u64("RDI", b'a' as u64).unwrap();
        emu.write_register_u64("RSI", bogus).unwrap();
        Fputc.run(&mut emu).unwrap();
        assert_eq!(ret(&mut emu), u64::MAX);
        assert_eq!(emu.guest_stderr_bytes(), b"");
        let at = emu.errno_address().unwrap();
        let errno = emu.state.read_space(emu.state.ram_space(), at, 4).unwrap();
        assert_eq!(u32::from_le_bytes(errno.try_into().unwrap()), 9);
    }

    #[test]
    fn stderr_import_reads_a_file_that_maps_to_fd2() {
        // The stripped compress fixture reaches `stderr` through a
        // GLOB_DAT GOT slot.
        let emu_slot = {
            let mut emu = emu_for("compress_o2_stripped.elf", true);
            let slot = emu
                .binary
                .inner()
                .iat_symbols
                .iter()
                .find(|(_, name)| name.split('@').next() == Some("stderr"))
                .map(|(&slot, _)| slot)
                .expect("fixture imports stderr");
            let ram = emu.state.ram_space();
            // GOT slot -> the `stderr` variable -> the FILE.
            let variable = u64::from_le_bytes(
                emu.state
                    .read_space(ram, slot, 8)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            );
            assert!(variable < 0xFFFF_FFF0_0000_0000, "still an HLE trampoline");
            let file = u64::from_le_bytes(
                emu.state
                    .read_space(ram, variable, 8)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            );
            (LinuxStdio::file_fd(&emu, file), emu.stdio_block.is_some())
        };
        assert_eq!(emu_slot, (Some(2), true));
    }

    #[test]
    fn file_fd_rejects_pointers_outside_the_three_streams() {
        let mut emu = tiny_emu();
        assert_eq!(LinuxStdio::file_fd(&emu, 0x1000), None);
        let one = stream(&mut emu, 1);
        assert_eq!(LinuxStdio::file_fd(&emu, one), Some(1));
        assert_eq!(LinuxStdio::file_fd(&emu, one + 8), None);
        let past_end = stream(&mut emu, 2) + FILE_STRIDE;
        assert_eq!(LinuxStdio::file_fd(&emu, past_end), None);
    }

    #[test]
    fn scanf_fgets_and_getchar_match_the_probe() {
        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);
        let stdin = stream(&mut emu, 0);
        emu.seed_stdin(b"7\n42\nZ");

        // scanf("%d\n", &a)
        let fmt = base;
        let a_ptr = base + 0x40;
        let buf = base + 0x80;
        emu.state.write_ram_unwatched(fmt, b"%d\n\0").unwrap();
        emu.write_register_u64("RDI", fmt).unwrap();
        emu.write_register_u64("RSI", a_ptr).unwrap();
        Scanf.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 1);
        let ram = emu.state.ram_space();
        let a = i32::from_le_bytes(
            emu.state
                .read_space(ram, a_ptr, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(a, 7);

        // fgets(buf, 32, stdin)
        emu.write_register_u64("RDI", buf).unwrap();
        emu.write_register_u64("RSI", 32).unwrap();
        emu.write_register_u64("RDX", stdin).unwrap();
        Fgets.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), buf);
        assert_eq!(read_string(&mut emu, buf).unwrap(), "42\n");

        // getchar()
        Getchar.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), u64::from(b'Z'));

        // EOF on next getchar()
        Getchar.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap() as i32, -1);

        // gets(buf)
        emu.seed_stdin(b"hello\n");
        emu.write_register_u64("RDI", buf).unwrap();
        Gets.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), buf);
        assert_eq!(read_string(&mut emu, buf).unwrap(), "hello");
    }

    #[test]
    fn fputs_writes_to_stdout_and_stderr_and_rejects_unknown_stream() {
        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x1000, crate::pcode::page_map::prot::RW, true);
        emu.state
            .write_ram_unwatched(base, b"via fputs\n\0")
            .unwrap();

        let stdout = stream(&mut emu, 1);
        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", stdout).unwrap();
        Fputs.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 10);
        assert_eq!(emu.vfs.files[&1].content.as_slice(), b"via fputs\n");

        let stderr = stream(&mut emu, 2);
        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", stderr).unwrap();
        Fputs.run(&mut emu).unwrap();
        assert_eq!(emu.guest_stderr_bytes(), b"via fputs\n");

        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", 0).unwrap();
        Fputs.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap() as i32, -1);
    }
}
