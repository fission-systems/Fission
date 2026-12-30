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

#[derive(Clone, Copy)]
enum DataImportKind {
    Stream(u64),
    Pointer,
    EmptyPtrArray,
}

/// Well-known glibc/coreutils startup data variables whose initial values are
/// specified by the runtime ABI. `getopt` globals (`optind`, etc.) stay
/// unbound until modeled as a unit (see `tests/integration/unmodelled_data_import.rs`),
/// and unknown data imports remain unbound so accesses to unmodeled objects
/// still fault.
const KNOWN_DATA_IMPORTS: &[(&str, DataImportKind)] = &[
    ("program_invocation_name", DataImportKind::Pointer),
    ("program_invocation_short_name", DataImportKind::Pointer),
    ("__progname", DataImportKind::Pointer),
    ("__progname_full", DataImportKind::Pointer),
    ("environ", DataImportKind::EmptyPtrArray),
];

fn bare_import_name(name: &str) -> &str {
    name.split('@')
        .next()
        .unwrap_or(name)
        .split('!')
        .next_back()
        .unwrap_or(name)
}

fn known_data_import(bare: &str) -> Option<DataImportKind> {
    if let Some(fd) = STREAM_VARIABLES.iter().position(|name| *name == bare) {
        return Some(DataImportKind::Stream(fd as u64 * 8));
    }
    if let Some(fd) = STREAM_OBJECTS.iter().position(|name| *name == bare) {
        return Some(DataImportKind::Stream(
            FILES_OFFSET + fd as u64 * FILE_STRIDE,
        ));
    }
    KNOWN_DATA_IMPORTS
        .iter()
        .find_map(|(name, kind)| (*name == bare).then_some(*kind))
}

impl DataImportKind {
    fn bind(self, emu: &mut Emulator) -> Result<u64> {
        if let Self::Stream(offset) = self {
            return Ok(LinuxStdio::block(emu)? + offset);
        }
        let array = matches!(self, Self::EmptyPtrArray);
        let size = if array { 16 } else { 8 };
        let addr = emu.heap_alloc(size)?;
        emu.state
            .write_ram_unwatched(addr, &[0; 16][..size as usize])?;
        if array {
            let cell = guest_word(emu, addr + 8);
            let ptr = usize::from(emu.arch.pointer_size);
            emu.state.write_ram_unwatched(addr, &cell[..ptr])?;
        }
        Ok(addr)
    }
}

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
        let load_bias =
            crate::os::linux::image_info::elf_load_bias(binary.inner(), emu.state.pie_placement);
        let ptr = usize::from(emu.arch.pointer_size);
        let ram = emu.state.ram_space();
        let mut entries: Vec<(u64, String)> = binary
            .inner()
            .iat_symbols
            .iter()
            .map(|(&slot, name)| (slot.wrapping_add(load_bias), name.clone()))
            .collect();
        entries.sort_unstable_by_key(|(slot, _)| *slot);
        let mut bound_data: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        for (slot, name) in entries {
            let bare = bare_import_name(&name);
            let Some(kind) = known_data_import(bare) else {
                continue;
            };
            let current = emu.state.read_space(ram, slot, ptr)?;
            let current = guest_load(emu, &current);
            if crate::os::linux::dynlink::is_bound_got_slot(&emu.state, &binary, current) {
                continue;
            }
            let address = if let Some(&address) = bound_data.get(bare) {
                address
            } else {
                let address = kind.bind(emu)?;
                bound_data.insert(bare.to_owned(), address);
                address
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

mod input;
pub use input::{Fgets, Getchar, Gets, Scanf};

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
        run_fprintf(emu, 0, 1, 2, "fprintf")
    }
}

/// `int __fprintf_chk(FILE *stream, int flag, const char *format, ...)`
pub struct FprintfChk;
impl SimProcedure for FprintfChk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let _flag = emu.read_arg(1)?;
        run_fprintf(emu, 0, 2, 3, "__fprintf_chk")
    }
}

fn run_fprintf(
    emu: &mut Emulator,
    stream_arg: usize,
    fmt_arg: usize,
    first_val_arg: usize,
    name: &str,
) -> Result<HleResult> {
    let fd = match stream_fd(emu, stream_arg)? {
        Ok(fd) => fd,
        Err(done) => return Ok(done),
    };
    let fmt_addr = emu.read_arg(fmt_arg)?;
    let fmt = read_string(emu, fmt_addr)?;
    let out = format_printf(emu, &fmt, first_val_arg)?;
    write_formatted_stream(emu, fd, &out, name)
}

fn write_formatted_stream(emu: &mut Emulator, fd: u64, out: &str, name: &str) -> Result<HleResult> {
    match write_stream(emu, fd, out.as_bytes()) {
        Some(n) => {
            tracing::info!("SimProcedure: {name}(fd {fd}) => {:?}", out);
            emu.write_return_val(n as u64)?;
            Ok(HleResult::Continue)
        }
        None => fail(emu, EBADF),
    }
}

/// SysV x86-64 `va_list` (`struct __va_list_tag[1]`): reads general-purpose
/// argument slots from `reg_save_area` until `gp_offset >= 48`, then from
/// `overflow_arg_area`.
struct SysVVaList {
    gp_offset: u32,
    overflow_arg_area: u64,
    reg_save_area: u64,
}

impl SysVVaList {
    fn read(emu: &Emulator, addr: u64) -> Option<Self> {
        let ram = emu.state.ram_space();
        let bytes = emu.state.read_space_readonly(ram, addr, 24).ok()?;
        if bytes.len() < 24 {
            return None;
        }
        Some(Self {
            gp_offset: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            overflow_arg_area: u64::from_le_bytes(bytes[8..16].try_into().ok()?),
            reg_save_area: u64::from_le_bytes(bytes[16..24].try_into().ok()?),
        })
    }
}

impl crate::os::format::ArgSource for SysVVaList {
    fn next_word(&mut self, emu: &mut Emulator) -> u64 {
        let src = if self.gp_offset < 48 {
            let slot = self.reg_save_area.wrapping_add(u64::from(self.gp_offset));
            self.gp_offset = self.gp_offset.saturating_add(8);
            slot
        } else {
            let slot = self.overflow_arg_area;
            self.overflow_arg_area = self.overflow_arg_area.wrapping_add(8);
            slot
        };
        let ram = emu.state.ram_space();
        match emu.state.read_space(ram, src, 8) {
            Ok(bytes) if bytes.len() == 8 => u64::from_le_bytes(bytes.try_into().expect("8 bytes")),
            _ => 0,
        }
    }
}

/// `int __vfprintf_chk(FILE *stream, int flag, const char *format, va_list ap)`
pub struct VfprintfChk;
impl SimProcedure for VfprintfChk {
    fn run(&self, emu: &mut Emulator) -> Result<HleResult> {
        let fd = match stream_fd(emu, 0)? {
            Ok(fd) => fd,
            Err(done) => return Ok(done),
        };
        let _flag = emu.read_arg(1)?;
        let fmt_addr = emu.read_arg(2)?;
        let ap_addr = emu.read_arg(3)?;
        let fmt = read_string(emu, fmt_addr)?;
        let is_x86_64 =
            emu.arch.pointer_size == 8 && emu.arch.name.to_ascii_lowercase().contains("x86");
        let out = if is_x86_64 {
            let Some(mut va) = SysVVaList::read(emu, ap_addr) else {
                anyhow::bail!("__vfprintf_chk: unreadable va_list at 0x{ap_addr:X}");
            };
            crate::os::format::format_c(emu, &fmt, &mut va)?
        } else {
            let mut va = crate::os::format::VaList::new(ap_addr, emu.arch.pointer_size == 8);
            crate::os::format::format_c(emu, &fmt, &mut va)?
        };
        write_formatted_stream(emu, fd, &out, "__vfprintf_chk")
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
    fn fprintf_chk_and_vfprintf_chk_skip_flag_and_format_to_stream() {
        let mut emu = tiny_emu();
        let base = 0x402000u64;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);
        let stdout = stream(&mut emu, 1);

        // __fprintf_chk(stdout, 1, "%s=%d\n", "k", 42)
        let fmt = base;
        let s = base + 0x40;
        emu.state.write_ram_unwatched(fmt, b"%s=%d\n\0").unwrap();
        emu.state.write_ram_unwatched(s, b"k\0").unwrap();
        emu.write_register_u64("RDI", stdout).unwrap();
        emu.write_register_u64("RSI", 1).unwrap();
        emu.write_register_u64("RDX", fmt).unwrap();
        emu.write_register_u64("RCX", s).unwrap();
        emu.write_register_u64("R8", 42).unwrap();
        FprintfChk.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 5);
        assert_eq!(emu.vfs.files[&1].content.as_slice(), b"k=42\n");

        // __vfprintf_chk(stdout, 1, "%d,%d", &va) with first arg in reg_save_area
        // (gp_offset = 40 -> last GP slot) and second arg in overflow_arg_area.
        let fmt2 = base + 0x80;
        let ap = base + 0x100;
        let reg_save = base + 0x140;
        let overflow = base + 0x1a0;
        emu.state.write_ram_unwatched(fmt2, b"%d,%d\0").unwrap();
        emu.state
            .write_ram_unwatched(reg_save + 40, &7u64.to_le_bytes())
            .unwrap();
        emu.state
            .write_ram_unwatched(overflow, &9u64.to_le_bytes())
            .unwrap();
        let mut va = [0u8; 24];
        va[0..4].copy_from_slice(&40u32.to_le_bytes());
        va[8..16].copy_from_slice(&overflow.to_le_bytes());
        va[16..24].copy_from_slice(&reg_save.to_le_bytes());
        emu.state.write_ram_unwatched(ap, &va).unwrap();
        emu.write_register_u64("RDI", stdout).unwrap();
        emu.write_register_u64("RSI", 1).unwrap();
        emu.write_register_u64("RDX", fmt2).unwrap();
        emu.write_register_u64("RCX", ap).unwrap();
        VfprintfChk.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 3);
        assert_eq!(emu.vfs.files[&1].content.as_slice(), b"k=42\n7,9");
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
    fn known_data_imports_bind_to_writable_cells_and_unknown_stay_unbound() {
        let mut emu = tiny_emu();
        let ram = emu.state.ram_space();
        let got_base = emu.heap_alloc(0x40).unwrap();
        let prog_slot = got_base;
        let prog_dup_slot = got_base + 8;
        let optind_slot = got_base + 16;
        let environ_slot = got_base + 24;
        let unknown_slot = got_base + 32;
        let stub = 0xFFFF_FFF1_0000_0020u64;
        for slot in [
            prog_slot,
            prog_dup_slot,
            optind_slot,
            environ_slot,
            unknown_slot,
        ] {
            emu.state
                .write_ram_unwatched(slot, &stub.to_le_bytes())
                .unwrap();
        }
        let mut iats = std::collections::HashMap::new();
        iats.insert(prog_slot, "program_invocation_name".to_string());
        iats.insert(
            prog_dup_slot,
            "program_invocation_name@GLIBC_2.2.5".to_string(),
        );
        iats.insert(optind_slot, "optind".to_string());
        iats.insert(environ_slot, "environ".to_string());
        iats.insert(unknown_slot, "custom_unknown_data".to_string());
        emu.binary = fission_loader::loader::LoadedBinaryBuilder::new(
            "data_imports.elf".to_string(),
            fission_loader::loader::DataBuffer::Heap(Vec::new()),
        )
        .format("ELF64")
        .arch_spec("x86:LE:64:default")
        .is_64bit(true)
        .add_iat_symbols(iats)
        .build()
        .unwrap();

        LinuxStdio::bind_data_imports(&mut emu).unwrap();

        let read_u64 = |emu: &mut Emulator, addr: u64| {
            u64::from_le_bytes(
                emu.state
                    .read_space(ram, addr, 8)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
        };
        let prog_cell = read_u64(&mut emu, prog_slot);
        let prog_dup_cell = read_u64(&mut emu, prog_dup_slot);
        assert!(prog_cell < 0xFFFF_FFF0_0000_0000, "still an HLE stub");
        assert_eq!(prog_cell, prog_dup_cell, "aliases share one cell");
        emu.state
            .write_ram_unwatched(prog_cell, &0x1234u64.to_le_bytes())
            .unwrap();
        assert_eq!(read_u64(&mut emu, prog_cell), 0x1234);

        let optind_cell = read_u64(&mut emu, optind_slot);
        assert_eq!(
            optind_cell, stub,
            "optind remains unbound for unmodelled_data_import"
        );

        let environ_cell = read_u64(&mut emu, environ_slot);
        let envp = read_u64(&mut emu, environ_cell);
        assert!(envp < 0xFFFF_FFF0_0000_0000);
        assert_eq!(read_u64(&mut emu, envp), 0);

        assert_eq!(read_u64(&mut emu, unknown_slot), stub);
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
    fn scanf_auto_base_preserves_the_first_non_digit() {
        let mut emu = tiny_emu();
        let base = 0x402000;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);
        emu.seed_stdin(b"0xAf!");
        emu.state.write_ram_unwatched(base, b"%i\0").unwrap();
        emu.write_register_u64("RDI", base).unwrap();
        emu.write_register_u64("RSI", base + 32).unwrap();
        Scanf.run(&mut emu).unwrap();
        assert_eq!(emu.read_register_u64("RAX").unwrap(), 1);
        let ram = emu.state.ram_space();
        assert_eq!(
            emu.state.read_space(ram, base + 32, 4).unwrap(),
            175u32.to_le_bytes()
        );
        assert_eq!(emu.guest_stdin(1), b"!");
    }

    fn scanf(emu: &mut Emulator, format: u64, destination: u64) -> i32 {
        emu.write_register_u64("RDI", format).unwrap();
        emu.write_register_u64("RSI", destination).unwrap();
        Scanf.run(emu).unwrap();
        emu.read_register_u64("RAX").unwrap() as i32
    }

    /// The byte that ended a field goes back in front of the host's input,
    /// not in place of it.
    #[test]
    fn scanf_goes_on_reading_the_host_after_a_byte_it_put_back() {
        let mut emu = tiny_emu();
        let base = 0x402000;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);
        emu.host_stdin = true;
        emu.set_host_stdin_reader(Box::new(std::io::Cursor::new(b"5 6\n7\n".to_vec())));
        emu.state.write_ram_unwatched(base, b"%d\0").unwrap();
        let ram = emu.state.ram_space();
        for expected in [5u32, 6, 7] {
            assert_eq!(scanf(&mut emu, base, base + 32), 1, "{expected}");
            let stored = emu.state.read_space(ram, base + 32, 4).unwrap();
            assert_eq!(stored, expected.to_le_bytes());
        }
        assert_eq!(scanf(&mut emu, base, base + 32), -1);
    }

    #[test]
    fn scanf_stores_a_field_at_its_declared_width() {
        let mut emu = tiny_emu();
        let base = 0x402000;
        emu.state
            .page_map
            .map_region(base, 0x2000, crate::pcode::page_map::prot::RW, true);
        emu.seed_stdin(b"1.5 -2.25e1 -3 -4 9.5 6");
        let ram = emu.state.ram_space();
        for (format, expected) in [
            (&b"%f\0"[..], 1.5f32.to_le_bytes().to_vec()),
            (b"%lf\0", (-22.5f64).to_le_bytes().to_vec()),
            (b"%hd\0", (-3i16).to_le_bytes().to_vec()),
            (b"%ld\0", (-4i64).to_le_bytes().to_vec()),
        ] {
            emu.state.write_ram_unwatched(base, format).unwrap();
            emu.state
                .write_ram_unwatched(base + 32, &[0xee; 9])
                .unwrap();
            assert_eq!(scanf(&mut emu, base, base + 32), 1, "{format:?}");
            let stored = emu.state.read_space(ram, base + 32, 9).unwrap();
            assert_eq!(stored[..expected.len()], expected, "{format:?}");
            assert!(stored[expected.len()..].iter().all(|byte| *byte == 0xee));
        }
        // x87's `long double` is not modelled, so nothing is stored.
        emu.state.write_ram_unwatched(base, b"%Lf\0").unwrap();
        assert_eq!(scanf(&mut emu, base, base + 32), 0);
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
