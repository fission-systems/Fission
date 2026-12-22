//! Fuzzing a closed-source Windows parser from a process snapshot.
//!
//! Design and measurements:
//! `docs/proposals/2026-12-04-snapshot-fuzzing-closed-source-windows.md`.
//!
//! The target process is captured once, on a real Windows machine, at the
//! moment it is about to parse (`crates/fission-fuzz/fixtures/src/snapimg.c`, an `FSNP` v1 file).
//! Here that image becomes the emulator's memory: every committed page of the
//! process, with its protection, and the stdcall the parser would have been
//! entered with. Each execution restores the checkpoint, binds the fuzz input
//! to the file the parser opens, and runs from the entry to a sentinel return
//! address.
//!
//! What runs and what does not:
//!
//! - **The target's own code runs** -- the filter and the runtime DLL it
//!   calls, as they sit in the snapshot, relocations and initialised globals
//!   included.
//! - **The system DLLs do not.** Every import of a *system* DLL slot in the
//!   target modules is rewritten to an emulator trampoline, so `HeapAlloc`,
//!   `ReadFile` and the rest are answered by [`SnapOs`], a small model of the
//!   Win32 surface the parser uses. Nothing here reaches `ntdll`, the WoW64
//!   transition or a syscall; a process-wide state the snapshot froze (TLS
//!   slots, the SEH chain, the TEB) is read from the snapshot's own memory.
//! - **A DLL the target loads at run time is mapped from its file**
//!   (`LoadLibrary` on a file among [`WinSnapOptions::files`]): sections,
//!   relocations, imports and exports are done by [`crate::winpe`], and
//!   its `DllMain` runs. The snapshot can start from the capture tool's
//!   file or from a user-mode minidump ([`crate::minidump`]).
//! - **An API nobody modelled stops the run** (`EmulatorStop`), never
//!   "returns 0": an unknown is reported as an unknown.
//! - **The heap is a page heap.** Every allocation sits at the end of its own
//!   pages with an unmapped page after it, and a freed block is unmapped, so
//!   an out-of-bounds write or a use after free is a page fault the moment it
//!   happens. A native run only crashes later, when a heap's metadata is
//!   next touched; the two disagree about *when*, never about *whether* a
//!   write left its block.
//!
//! No guest byte runs on the host: the interpreter executes the lifted P-code.

use crate::coverage::EdgeObserver;
use crate::harness::{CrashKind, CrashSignature, ExecStatus, FuzzTarget};
use crate::winpe::{Export, ImportRef, PAGE as PE_PAGE, PeImage, find_export, parse_forwarder};
use anyhow::{Context, Result, bail};
use fission_emulator::ConcolicPathState;
use fission_emulator::pcode::page_map::{AccessKind, prot};
use fission_emulator::{Emulator, HleResult, MachineState, OsEnvironment, RunOutcome, WindowsEnv};
use fission_loader::loader::LoadedBinary;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

/// The language every snapshot runs in: `snapimg.c` captures 32-bit x86.
const SNAPSHOT_LANGUAGE: &str = "x86:LE:32:default";
const PAGE: u64 = 0x1000;
const HEADER_BYTES: usize = 1 << 16;
const MODULE_TABLE: usize = 0x400;
const MODULE_ENTRY: usize = 40;

// ---------------------------------------------------------------- the image

/// A module the snapshot's process had loaded.
#[derive(Debug, Clone)]
pub struct SnapModule {
    pub name: String,
    /// The full file name `GetModuleFileName` returns; empty in a snapshot
    /// taken before the capture tool recorded it.
    pub path: String,
    pub base: u32,
    pub size: u32,
}

/// One captured run of committed pages.
#[derive(Debug, Clone)]
pub struct SnapRegion {
    pub base: u32,
    pub size: u32,
    /// The Win32 `PAGE_*` protection at capture.
    pub protect: u32,
    offset: usize,
}

/// A parsed `FSNP` v1 snapshot.
pub struct SnapImage {
    pub fs_base: u32,
    pub entry: u32,
    pub args: Vec<u32>,
    /// Address of the ANSI path inside the parser's `FILESPEC`.
    pub filespec_path: u32,
    pub modules: Vec<SnapModule>,
    /// Moveable-memory handles from before the snapshot:
    /// `(handle, what GlobalLock returned, size)`.
    pub aliases: Vec<(u32, u32, u32)>,
    pub regions: Vec<SnapRegion>,
    data: Vec<u8>,
}

fn le32(d: &[u8], at: usize) -> Result<u32> {
    let b = d.get(at..at + 4).context("snapshot header is truncated")?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

impl SnapImage {
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        if data.len() < HEADER_BYTES {
            bail!("snapshot is shorter than its header");
        }
        if le32(&data, 0)? != 0x504E_5346 || le32(&data, 4)? != 1 {
            bail!("not an FSNP v1 snapshot");
        }
        let fs_base = le32(&data, 8)?;
        let entry = le32(&data, 12)?;
        let nargs = le32(&data, 16)? as usize;
        if nargs > 4 {
            bail!("snapshot names {nargs} arguments, at most 4 are recorded");
        }
        let args = (0..nargs)
            .map(|i| le32(&data, 20 + 4 * i))
            .collect::<Result<Vec<_>>>()?;
        let filespec_path = le32(&data, 36)?;
        let nmod = le32(&data, 40)? as usize;
        if nmod > 120 {
            bail!("snapshot lists {nmod} modules");
        }
        let nalias = le32(&data, 44)? as usize;
        if nalias > 16 {
            bail!("snapshot lists {nalias} handle aliases, at most 16 are recorded");
        }
        let aliases = (0..nalias)
            .map(|i| {
                Ok((
                    le32(&data, 48 + 12 * i)?,
                    le32(&data, 52 + 12 * i)?,
                    le32(&data, 56 + 12 * i)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let mut modules = Vec::new();
        for i in 0..nmod {
            let at = MODULE_TABLE + i * MODULE_ENTRY;
            let raw = data.get(at..at + 32).context("module table is truncated")?;
            let end = raw.iter().position(|&b| b == 0).unwrap_or(32);
            let path = data
                .get(0x8000 + i * 264..0x8000 + i * 264 + 264)
                .map(|p| {
                    let n = p.iter().position(|&b| b == 0).unwrap_or(p.len());
                    String::from_utf8_lossy(&p[..n]).into_owned()
                })
                .unwrap_or_default();
            modules.push(SnapModule {
                name: String::from_utf8_lossy(&raw[..end]).into_owned(),
                path,
                base: le32(&data, at + 32)?,
                size: le32(&data, at + 36)?,
            });
        }
        let table = MODULE_TABLE + nmod * MODULE_ENTRY;
        let nreg = le32(&data, table)? as usize;
        let mut regions = Vec::new();
        let mut offset = HEADER_BYTES;
        for i in 0..nreg {
            let at = table + 4 + i * 12;
            if at + 12 > HEADER_BYTES {
                bail!("region table overflows the header block");
            }
            let size = le32(&data, at + 4)?;
            regions.push(SnapRegion {
                base: le32(&data, at)?,
                size,
                protect: le32(&data, at + 8)?,
                offset,
            });
            offset = offset
                .checked_add(size as usize)
                .context("region sizes overflow")?;
        }
        if offset > data.len() {
            bail!(
                "snapshot is truncated: regions need {offset} bytes, file has {}",
                data.len()
            );
        }
        Ok(Self {
            fs_base,
            entry,
            args,
            filespec_path,
            modules,
            aliases,
            regions,
            data,
        })
    }

    /// A snapshot assembled from parts rather than read from an `FSNP` file
    /// (see [`crate::minidump`]). `regions` are `(base, Win32 PAGE_* protect,
    /// bytes)`; the bytes are kept in the order given.
    pub fn from_parts(
        fs_base: u32,
        entry: u32,
        mut args: Vec<u32>,
        filespec_path: u32,
        modules: Vec<SnapModule>,
        regions: Vec<(u32, u32, Vec<u8>)>,
    ) -> Self {
        args.truncate(4);
        let mut data = Vec::new();
        let regions = regions
            .into_iter()
            .map(|(base, protect, bytes)| {
                let region = SnapRegion {
                    base,
                    size: bytes.len() as u32,
                    protect,
                    offset: data.len(),
                };
                data.extend_from_slice(&bytes);
                region
            })
            .collect();
        Self {
            fs_base,
            entry,
            args,
            filespec_path,
            modules,
            aliases: Vec::new(),
            regions,
            data,
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        Self::parse(std::fs::read(path).with_context(|| format!("reading {}", path.display()))?)
    }

    pub fn region_bytes(&self, r: &SnapRegion) -> &[u8] {
        &self.data[r.offset..r.offset + r.size as usize]
    }

    /// `len` bytes of the captured process at `addr`, if one region holds them.
    pub fn read(&self, addr: u32, len: usize) -> Option<&[u8]> {
        let r = self
            .regions
            .iter()
            .find(|r| addr >= r.base && (addr - r.base) as usize + len <= r.size as usize)?;
        let at = (addr - r.base) as usize;
        Some(&self.region_bytes(r)[at..at + len])
    }

    pub fn module(&self, name: &str) -> Option<&SnapModule> {
        self.modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case(name))
    }
}

/// Writes an `FSNP` v1 file: the inverse of [`SnapImage::parse`].
///
/// For a snapshot that was not captured from a live process, such as the
/// test fixture's: [`SnapBuilder::from_pe32`] lays a PE32 file out the way
/// the Windows loader would at its preferred base. A capture of a process
/// that has run (`crates/fission-fuzz/fixtures/src/snapimg.c`) is what finds bugs behind the
/// state the application builds; this is for a harness test, or for a DLL
/// whose entry needs nothing but its own image.
#[derive(Debug, Clone, Default)]
pub struct SnapBuilder {
    pub fs_base: u32,
    pub entry: u32,
    pub args: Vec<u32>,
    pub filespec_path: u32,
    pub modules: Vec<SnapModule>,
    pub aliases: Vec<(u32, u32, u32)>,
    /// `(base, Win32 PAGE_* protection, bytes)`; the length is a whole
    /// number of pages.
    pub regions: Vec<(u32, u32, Vec<u8>)>,
}

/// Where [`SnapBuilder::from_pe32`] puts the thread environment block, and
/// the ANSI path of the input file.
pub const COLD_TEB: u32 = 0x7FFD_E000;
pub const COLD_INPUT_PATH_AT: u32 = 0x0020_0000;

impl SnapBuilder {
    /// A PE32 file mapped at its preferred base, a one-page TEB with an empty
    /// SEH chain, and a call of `entry_rva` with one stdcall argument: the
    /// address of `input_path`, an ANSI string. `install_dir` and the file
    /// name are what `GetModuleFileName` answers, `C:\dir`-style.
    pub fn from_pe32(
        pe: &[u8],
        file_name: &str,
        install_dir: &str,
        entry_rva: u32,
        input_path: &str,
    ) -> Result<Self> {
        let u16_at = |at: usize| -> Result<u32> {
            let b = pe.get(at..at + 2).context("PE file is truncated")?;
            Ok(u32::from(u16::from_le_bytes([b[0], b[1]])))
        };
        let u32_at = |at: usize| -> Result<u32> { le32(pe, at) };
        if pe.get(..2) != Some(b"MZ") {
            bail!("not a PE file (no MZ header)");
        }
        let nt = u32_at(0x3C)? as usize;
        if pe.get(nt..nt + 4) != Some(b"PE\0\0") {
            bail!("not a PE file (no PE signature)");
        }
        let nsections = u16_at(nt + 6)? as usize;
        let opt_size = u16_at(nt + 20)? as usize;
        let opt = nt + 24;
        if u16_at(opt)? != 0x10B {
            bail!("not a PE32 image (the optional header is not PE32)");
        }
        let base = u32_at(opt + 28)?;
        let section_alignment = u32_at(opt + 32)?;
        let size_of_image = u32_at(opt + 56)?;
        let size_of_headers = u32_at(opt + 60)?;
        if section_alignment < PAGE as u32 {
            bail!("section alignment {section_alignment:#x} is below a page");
        }
        let page_up = |n: u32| n.div_ceil(PAGE as u32) * PAGE as u32;
        let mut regions = Vec::new();
        let mut headers = pe
            .get(..size_of_headers as usize)
            .context("headers are truncated")?
            .to_vec();
        headers.resize(page_up(size_of_headers) as usize, 0);
        regions.push((base, 0x02, headers));
        for i in 0..nsections {
            let at = opt + opt_size + i * 40;
            let vsize = u32_at(at + 8)?;
            let va = u32_at(at + 12)?;
            let raw_size = u32_at(at + 16)?;
            let raw_at = u32_at(at + 20)? as usize;
            let flags = u32_at(at + 36)?;
            let len = page_up(vsize.max(raw_size));
            if va % PAGE as u32 != 0 || va.saturating_add(len) > size_of_image {
                bail!("section {i} does not fit the image");
            }
            let mut bytes = vec![0u8; len as usize];
            let copy = raw_size.min(vsize) as usize;
            if copy != 0 {
                bytes[..copy].copy_from_slice(
                    pe.get(raw_at..raw_at + copy)
                        .context("section data is truncated")?,
                );
            }
            let protect = match (flags & 0x2000_0000 != 0, flags & 0x8000_0000 != 0) {
                (true, true) => 0x40,
                (true, false) => 0x20,
                (false, true) => 0x04,
                (false, false) => 0x02,
            };
            regions.push((base + va, protect, bytes));
        }
        // The thread block: an empty SEH chain, a stack range, a self pointer.
        let mut teb = vec![0u8; PAGE as usize];
        teb[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        teb[4..8].copy_from_slice(&0x0013_0000u32.to_le_bytes());
        teb[8..12].copy_from_slice(&0x0012_0000u32.to_le_bytes());
        teb[0x18..0x1C].copy_from_slice(&COLD_TEB.to_le_bytes());
        regions.push((COLD_TEB, 0x04, teb));
        let mut path = vec![0u8; PAGE as usize];
        let text = input_path.as_bytes();
        if text.len() >= path.len() {
            bail!("input path is longer than a page");
        }
        path[..text.len()].copy_from_slice(text);
        regions.push((COLD_INPUT_PATH_AT, 0x04, path));
        Ok(Self {
            fs_base: COLD_TEB,
            entry: base + entry_rva,
            args: vec![COLD_INPUT_PATH_AT],
            filespec_path: COLD_INPUT_PATH_AT,
            modules: vec![SnapModule {
                name: file_name.to_string(),
                path: format!("{install_dir}\\{file_name}"),
                base,
                size: size_of_image,
            }],
            aliases: Vec::new(),
            regions,
        })
    }

    /// The `FSNP` v1 bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.args.len() > 4 || self.aliases.len() > 16 || self.modules.len() > 120 {
            bail!("more arguments, aliases or modules than the format records");
        }
        let table = MODULE_TABLE + self.modules.len() * MODULE_ENTRY;
        if table + 4 + self.regions.len() * 12 > 0x8000 {
            bail!("the region table does not fit its header block");
        }
        let mut out = vec![0u8; HEADER_BYTES];
        let mut put = |at: usize, v: u32| out[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(0, 0x504E_5346);
        put(4, 1);
        put(8, self.fs_base);
        put(12, self.entry);
        put(16, self.args.len() as u32);
        for (i, a) in self.args.iter().enumerate() {
            put(20 + 4 * i, *a);
        }
        put(36, self.filespec_path);
        put(40, self.modules.len() as u32);
        put(44, self.aliases.len() as u32);
        for (i, (h, p, n)) in self.aliases.iter().enumerate() {
            put(48 + 12 * i, *h);
            put(52 + 12 * i, *p);
            put(56 + 12 * i, *n);
        }
        for (i, m) in self.modules.iter().enumerate() {
            let at = MODULE_TABLE + i * MODULE_ENTRY;
            if m.name.len() >= 32 || m.path.len() >= 264 {
                bail!("module name or path of {} is too long", m.name);
            }
            out[at..at + m.name.len()].copy_from_slice(m.name.as_bytes());
            out[at + 32..at + 36].copy_from_slice(&m.base.to_le_bytes());
            out[at + 36..at + 40].copy_from_slice(&m.size.to_le_bytes());
            let p = 0x8000 + i * 264;
            out[p..p + m.path.len()].copy_from_slice(m.path.as_bytes());
        }
        out[table..table + 4].copy_from_slice(&(self.regions.len() as u32).to_le_bytes());
        for (i, (base, protect, bytes)) in self.regions.iter().enumerate() {
            if bytes.len() % PAGE as usize != 0 {
                bail!("region at {base:#x} is not a whole number of pages");
            }
            let at = table + 4 + i * 12;
            out[at..at + 4].copy_from_slice(&base.to_le_bytes());
            out[at + 4..at + 8].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
            out[at + 8..at + 12].copy_from_slice(&protect.to_le_bytes());
        }
        for (_, _, bytes) in &self.regions {
            out.extend_from_slice(bytes);
        }
        Ok(out)
    }
}

/// The emulator protection for a Win32 `PAGE_*` value.
fn emu_prot(protect: u32) -> u8 {
    let mut p = prot::VALID;
    match protect & 0xFF {
        0x02 => p |= prot::READ,
        0x04 | 0x08 => p |= prot::READ | prot::WRITE,
        0x10 => p |= prot::READ | prot::EXEC,
        0x20 => p |= prot::READ | prot::EXEC,
        0x40 | 0x80 => p |= prot::READ | prot::WRITE | prot::EXEC,
        _ => p |= prot::READ,
    }
    p
}

// ------------------------------------------------------------ guest helpers

fn rd(emu: &mut Emulator, addr: u64, n: usize) -> Result<Vec<u8>> {
    let ram = emu.state.ram_space();
    emu.state.read_space(ram, addr, n)
}

fn wr(emu: &mut Emulator, addr: u64, data: &[u8]) -> Result<()> {
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, addr, data)
}

/// A write the *loader* makes: it ignores page protection, as the Windows
/// loader does when it fills an import table that ends up read-only.
fn wr_loader(emu: &mut Emulator, addr: u64, data: &[u8]) -> Result<()> {
    emu.state.write_ram_unprotected(addr, data)
}

fn rd32(emu: &mut Emulator, addr: u64) -> Result<u32> {
    let b = rd(emu, addr, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn wr32(emu: &mut Emulator, addr: u64, v: u32) -> Result<()> {
    wr(emu, addr, &v.to_le_bytes())
}

fn cstr(emu: &mut Emulator, addr: u64, max: usize) -> Result<String> {
    let mut out = Vec::new();
    for i in 0..max as u64 {
        let b = rd(emu, addr + i, 1)?[0];
        if b == 0 {
            break;
        }
        out.push(b);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn wstr(emu: &mut Emulator, addr: u64, max: usize) -> Result<String> {
    let mut units = Vec::new();
    for i in 0..max as u64 {
        let b = rd(emu, addr + 2 * i, 2)?;
        let u = u16::from_le_bytes([b[0], b[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    Ok(String::from_utf16_lossy(&units))
}

fn arg(emu: &mut Emulator, i: usize) -> Result<u32> {
    Ok(emu.read_arg(i)? as u32)
}

/// Return `value` from the API being called, popping `pop` bytes of stdcall
/// arguments. The emulator's own return path pops by a table keyed on the
/// API's name; this one is told, so an API that is not in that table cannot
/// leave the stack skewed.
fn ret(emu: &mut Emulator, value: u32, pop: u32) -> Result<HleResult> {
    emu.write_return_val(u64::from(value))?;
    let sp_reg = emu.arch.sp_reg;
    let sp = emu.read_register_u64(sp_reg)?;
    let ra = rd32(emu, sp)?;
    emu.write_register_u64(sp_reg, sp + 4 + u64::from(pop))?;
    Ok(HleResult::JumpTo(u64::from(ra)))
}

// ---------------------------------------------------------------- OS model

/// State the OS model keeps outside guest memory. It is part of every
/// checkpoint, so two executions never see each other's handles or blocks.
#[derive(Clone, Default)]
struct SnapState {
    /// `ptr -> (region base, region length, requested size)`.
    blocks: BTreeMap<u32, (u64, u64, u32)>,
    /// `handle -> (source, position)`; source 0 is the fuzz input, `n` the
    /// `n`th static file.
    files: BTreeMap<u32, (u32, u32)>,
    next_handle: u32,
    /// APIs called, in order of first call.
    seen: Vec<String>,
    /// DLLs this execution mapped with `LoadLibrary`, in load order.
    loaded: Vec<SnapModule>,
}

struct Shared {
    input: Mutex<Vec<u8>>,
    state: Mutex<SnapState>,
    /// The path the parser opens, lower-cased.
    input_path: Mutex<String>,
    /// Files the process could see besides its input, read-only:
    /// `(lower-case full path, bytes)`. They live in the directory the
    /// target module (the first target) was loaded from.
    static_files: Vec<(String, Vec<u8>)>,
    /// The snapshot's module list, for `GetModuleHandleA`.
    modules: Mutex<Vec<SnapModule>>,
    /// Moveable-memory handles that predate the snapshot, which this model
    /// cannot see into: `(handle, locked pointer, size)`.
    aliases: Vec<(u32, u32, u32)>,
    /// The target modules (lower-case file names): the snapshot's modules
    /// whose code runs, and so the ones `GetProcAddress` answers from their
    /// real export tables. Every other snapshot module is a system DLL.
    targets: Vec<String>,
    /// Run each `LoadLibrary`'d DLL's entry point (`DllMain`).
    run_dll_main: bool,
    /// Parsed `static_files` that are PE images, by index. Parsing is a pure
    /// function of the file, so it is cached outside the checkpoint.
    pes: Mutex<BTreeMap<usize, Arc<PeImage>>>,
}

/// What one checkpoint puts back: this model's state, and the state of the
/// emulator's environment that the delegated calls write (`GetProcAddress`
/// adds trampolines to its import table).
struct SnapCheckpoint {
    state: SnapState,
    inner: Option<Arc<dyn std::any::Any + Send + Sync>>,
}

/// The Win32 model: this crate's handlers first, a few of the emulator's own
/// for the string and code-page APIs, and a stop for everything else.
pub struct SnapOs {
    inner: WindowsEnv,
    shared: Arc<Shared>,
}

/// What the emulator's own handlers answer correctly, with the stdcall bytes
/// each pops. Anything not here and not in [`SnapOs::handle`] stops the run.
const DELEGATED: &[(&str, u32)] = &[
    ("GetProcAddress", 8),
    ("MultiByteToWideChar", 24),
    ("WideCharToMultiByte", 32),
    ("lstrlenA", 4),
    ("lstrcpyA", 8),
    ("lstrcatA", 8),
    ("lstrcpynA", 12),
    ("lstrcmpA", 8),
    ("GetCommandLineA", 0),
    ("GetEnvironmentVariableA", 12),
];

/// APIs that need no model beyond an answer: stdcall bytes and the value
/// returned. A parser that *depends* on the value belongs in `handle`.
const CONSTANT: &[(&str, u32, u32)] = &[
    ("InitializeCriticalSection", 4, 0),
    ("EnterCriticalSection", 4, 0),
    ("LeaveCriticalSection", 4, 0),
    ("DeleteCriticalSection", 4, 0),
    ("OutputDebugStringA", 4, 0),
    ("SetLastError", 4, 0),
    ("Sleep", 4, 0),
    ("IsBadReadPtr", 8, 0),
    ("IsBadWritePtr", 8, 0),
    ("GetCurrentProcess", 0, 0xFFFF_FFFF),
    ("GetVersion", 0, 0x0000_0A00),
    ("GetACP", 0, 1252),
    ("GetOEMCP", 0, 437),
    ("GetTickCount", 0, 0x1000),
    ("GetFileType", 4, 1),
    ("FlushFileBuffers", 4, 1),
    ("GetStdHandle", 4, 0x0000_0007),
    ("SetHandleCount", 4, 64),
    ("FreeLibrary", 4, 1),
    ("SetErrorMode", 4, 0),
    ("UnlockFile", 20, 1),
    // GDI and USER, answered without drawing anything: the handles are
    // distinct non-zero tokens, drawing calls succeed. A parser that branches
    // on these (a device's capabilities, say) belongs in `handle`.
    ("GetActiveWindow", 0, 0),
    ("LoadCursorA", 8, 0x00D0_0001),
    ("SetCursor", 4, 0x00D0_0001),
    ("LoadBitmapA", 8, 0),
    ("GetFocus", 0, 0),
    ("SetFocus", 4, 0),
    ("IsWindow", 4, 0),
    ("GetParent", 4, 0),
    ("GetDlgItem", 8, 0),
    ("GetSystemMetrics", 4, 800),
    ("GetObjectType", 4, 9),
    ("SetMetaFileBitsEx", 8, 0x00A0_0001),
    ("GetMetaFileA", 4, 0x00A0_0001),
    ("PlayMetaFile", 8, 1),
    ("DeleteMetaFile", 4, 1),
    ("DeleteEnhMetaFile", 4, 1),
    ("GetEnhMetaFileA", 4, 0),
    ("SetEnhMetaFileBits", 8, 0),
    ("CreateCompatibleDC", 4, 0x00B0_0001),
    ("GetDC", 4, 0x00B0_0002),
    ("CreateDCA", 16, 0x00B0_0003),
    ("ReleaseDC", 8, 1),
    ("DeleteDC", 4, 1),
    ("SetMapMode", 8, 1),
    ("SetViewportExtEx", 16, 1),
    ("SetViewportOrgEx", 16, 1),
    ("SetWindowExtEx", 16, 1),
    ("SetWindowOrgEx", 16, 1),
    ("SelectObject", 8, 0x00C0_0001),
    ("GetStockObject", 4, 0x00C0_0002),
    ("CreateSolidBrush", 4, 0x00C0_0003),
    ("CreateFontIndirectA", 4, 0x00C0_0004),
    ("DeleteObject", 4, 1),
    ("GetObjectA", 12, 0),
    ("GetTextMetricsA", 8, 1),
    ("GetTextExtentPointA", 16, 1),
    ("SetTextAlign", 8, 0),
    ("SetTextColor", 8, 0),
    ("SetBkColor", 8, 0),
    ("SetTextCharacterExtra", 8, 0),
    ("IntersectClipRect", 20, 2),
    ("OffsetClipRgn", 12, 2),
    ("Rectangle", 20, 1),
    ("TextOutA", 20, 1),
    ("PolyBezier", 12, 1),
    ("BitBlt", 36, 1),
    ("EnumFontFamiliesA", 16, 1),
];

const HEAP_HANDLE: u32 = 0x0015_0000;

impl SnapOs {
    fn page_alloc(&self, emu: &mut Emulator, size: u32) -> u32 {
        let body = u64::from(size.max(1)).div_ceil(8) * 8;
        let len = body.div_ceil(PAGE) * PAGE;
        let base = emu
            .state
            .page_map
            .mmap_anon(len + PAGE, prot::READ | prot::WRITE);
        if base == 0 || base + len + PAGE > 0xFFFF_FFFF {
            return 0;
        }
        emu.state.page_map.unmap_region(base + len, PAGE);
        emu.state.zero_range(base, len);
        let ptr = (base + len - body) as u32;
        self.shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blocks
            .insert(ptr, (base, len, size));
        ptr
    }

    /// Free a block this model handed out. A pointer from before the
    /// snapshot (the process's own heap) is left alone.
    fn page_free(&self, emu: &mut Emulator, ptr: u32) {
        let block = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blocks
            .remove(&ptr);
        if let Some((base, len, _)) = block {
            emu.state.page_map.unmap_region(base, len);
        }
    }

    fn block_size(&self, ptr: u32) -> Option<u32> {
        self.shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blocks
            .get(&ptr)
            .map(|b| b.2)
    }

    fn realloc(&self, emu: &mut Emulator, ptr: u32, size: u32) -> Result<u32> {
        let new = self.page_alloc(emu, size);
        if new != 0 && ptr != 0 {
            let old = self.block_size(ptr).unwrap_or(0).min(size);
            if old > 0 {
                let bytes = rd(emu, u64::from(ptr), old as usize)?;
                wr(emu, u64::from(new), &bytes)?;
            }
            self.page_free(emu, ptr);
        }
        Ok(new)
    }

    /// Which file `path` names: 0 the fuzz input, `n` the `n`th static file.
    fn lookup(&self, path: &str) -> Option<u32> {
        let want = self
            .shared
            .input_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let full = path.to_ascii_lowercase().replace('/', "\\");
        if full == want {
            return Some(0);
        }
        self.shared
            .static_files
            .iter()
            .position(|f| f.0 == full)
            .map(|i| i as u32 + 1)
    }

    fn open_path(&self, emu: &mut Emulator, path_ptr: u32) -> Result<u32> {
        let path = cstr(emu, u64::from(path_ptr), 512)?;
        let Some(src) = self.lookup(&path) else {
            emu.win_last_error = 2; // ERROR_FILE_NOT_FOUND
            return Ok(0xFFFF_FFFF);
        };
        let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.next_handle += 4;
        let handle = 0x100 + st.next_handle;
        st.files.insert(handle, (src, 0));
        Ok(handle)
    }

    /// The bytes behind source `src`.
    fn source_bytes(&self, src: u32) -> Vec<u8> {
        if src == 0 {
            self.shared
                .input
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        } else {
            self.shared.static_files[src as usize - 1].1.clone()
        }
    }

    fn read_input(
        &self,
        emu: &mut Emulator,
        handle: u32,
        buf: u32,
        want: u32,
    ) -> Result<Option<u32>> {
        let (src, pos) = {
            let st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(&entry) = st.files.get(&handle) else {
                return Ok(None);
            };
            entry
        };
        let data = self.source_bytes(src);
        let from = (pos as usize).min(data.len());
        let to = from.saturating_add(want as usize).min(data.len());
        let bytes = data[from..to].to_vec();
        if !bytes.is_empty() {
            wr(emu, u64::from(buf), &bytes)?;
        }
        let got = bytes.len() as u32;
        self.shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .files
            .insert(handle, (src, pos + got));
        Ok(Some(got))
    }

    fn seek_input(&self, handle: u32, off: i32, method: u32) -> Option<u32> {
        let src = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .files
            .get(&handle)?
            .0;
        let len = self.source_bytes(src).len() as i64;
        let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = st.files.get_mut(&handle)?;
        let base = match method {
            0 => 0,
            1 => i64::from(entry.1),
            _ => len,
        };
        let new = (base + i64::from(off)).max(0) as u32;
        entry.1 = new;
        Some(new)
    }

    /// `GetPrivateProfileString` for a static INI file: `section`/`key` are
    /// compared without regard to case, `;` starts a comment.
    fn ini_lookup(&self, file: &str, section: &str, key: &str) -> Option<String> {
        let src = self.lookup(file)?;
        let text = String::from_utf8_lossy(&self.source_bytes(src)).into_owned();
        let mut current = String::new();
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with(';') || line.is_empty() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.split(']').next()) {
                current = name.trim().to_ascii_lowercase();
            } else if current == section.to_ascii_lowercase() {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim().eq_ignore_ascii_case(key) {
                        return Some(v.trim().to_string());
                    }
                }
            }
        }
        None
    }

    /// The APIs this crate models. `None` means "not mine".
    fn handle(&self, emu: &mut Emulator, name: &str) -> Result<Option<HleResult>> {
        let r = match name {
            // ---- memory
            "GetProcessHeap" => ret(emu, HEAP_HANDLE, 0)?,
            "HeapCreate" => ret(emu, HEAP_HANDLE, 12)?,
            "HeapDestroy" => ret(emu, 1, 4)?,
            "HeapAlloc" => {
                let size = arg(emu, 2)?;
                let p = self.page_alloc(emu, size);
                ret(emu, p, 12)?
            }
            "HeapFree" => {
                let p = arg(emu, 2)?;
                self.page_free(emu, p);
                ret(emu, 1, 12)?
            }
            "HeapReAlloc" => {
                let (p, size) = (arg(emu, 2)?, arg(emu, 3)?);
                let n = self.realloc(emu, p, size)?;
                ret(emu, n, 16)?
            }
            "HeapSize" => {
                let p = arg(emu, 2)?;
                ret(emu, self.block_size(p).unwrap_or(0xFFFF_FFFF), 12)?
            }
            "LocalAlloc" | "GlobalAlloc" => {
                let size = arg(emu, 1)?;
                let p = self.page_alloc(emu, size);
                ret(emu, p, 8)?
            }
            "LocalFree" | "GlobalFree" => {
                let p = arg(emu, 0)?;
                self.page_free(emu, p);
                ret(emu, 0, 4)?
            }
            "LocalLock" | "GlobalLock" => {
                let p = arg(emu, 0)?;
                let locked = self
                    .shared
                    .aliases
                    .iter()
                    .find(|a| a.0 == p)
                    .map_or(p, |a| a.1);
                ret(emu, locked, 4)?
            }
            "LocalHandle" | "GlobalHandle" => {
                let p = arg(emu, 0)?;
                let handle = self
                    .shared
                    .aliases
                    .iter()
                    .find(|a| a.1 == p)
                    .map_or(p, |a| a.0);
                ret(emu, handle, 4)?
            }
            "LocalUnlock" | "GlobalUnlock" => ret(emu, 0, 4)?,
            "LocalSize" | "GlobalSize" => {
                let p = arg(emu, 0)?;
                let known = self
                    .block_size(p)
                    .or_else(|| self.shared.aliases.iter().find(|a| a.0 == p).map(|a| a.2));
                ret(emu, known.unwrap_or(0), 4)?
            }
            "LocalReAlloc" | "GlobalReAlloc" => {
                let (p, size) = (arg(emu, 0)?, arg(emu, 1)?);
                let n = self.realloc(emu, p, size)?;
                ret(emu, n, 12)?
            }
            "VirtualAlloc" => {
                let size = arg(emu, 1)?;
                let p = self.page_alloc(emu, size);
                ret(emu, p, 16)?
            }
            "VirtualFree" => {
                let p = arg(emu, 0)?;
                self.page_free(emu, p);
                ret(emu, 1, 12)?
            }
            // ---- the input file
            "OpenFile" => {
                // (name, OFSTRUCT*, style). OF_EXIST opens, closes and says
                // 1; the OFSTRUCT's `szPathName` (offset 8) gets the name.
                let (p, ofs, style) = (arg(emu, 0)?, arg(emu, 1)?, arg(emu, 2)?);
                let name = cstr(emu, u64::from(p), 260)?;
                if ofs != 0 {
                    let mut bytes = name.clone().into_bytes();
                    bytes.truncate(127);
                    bytes.push(0);
                    wr(emu, u64::from(ofs) + 8, &bytes)?;
                }
                let h = self.open_path(emu, p)?;
                if style & 0x4000 != 0 && h != 0xFFFF_FFFF {
                    self.shared
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .files
                        .remove(&h);
                    ret(emu, 1, 12)?
                } else {
                    ret(emu, h, 12)?
                }
            }
            "_lopen" => {
                let p = arg(emu, 0)?;
                let h = self.open_path(emu, p)?;
                ret(emu, h, 8)?
            }
            "CreateFileA" => {
                let p = arg(emu, 0)?;
                let h = self.open_path(emu, p)?;
                ret(emu, h, 28)?
            }
            "_lclose" | "CloseHandle" => {
                let h = arg(emu, 0)?;
                self.shared
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .files
                    .remove(&h);
                ret(emu, if name == "_lclose" { 0 } else { 1 }, 4)?
            }
            "_lread" => {
                let (h, buf, n) = (arg(emu, 0)?, arg(emu, 1)?, arg(emu, 2)?);
                let got = self.read_input(emu, h, buf, n)?;
                ret(emu, got.unwrap_or(0xFFFF_FFFF), 12)?
            }
            "ReadFile" => {
                let (h, buf, n, out) = (arg(emu, 0)?, arg(emu, 1)?, arg(emu, 2)?, arg(emu, 3)?);
                match self.read_input(emu, h, buf, n)? {
                    Some(got) => {
                        if out != 0 {
                            wr32(emu, u64::from(out), got)?;
                        }
                        ret(emu, 1, 20)?
                    }
                    None => ret(emu, 0, 20)?,
                }
            }
            "_llseek" => {
                let (h, off, origin) = (arg(emu, 0)?, arg(emu, 1)? as i32, arg(emu, 2)?);
                let p = self.seek_input(h, off, origin);
                ret(emu, p.unwrap_or(0xFFFF_FFFF), 12)?
            }
            "SetFilePointer" => {
                let (h, off, method) = (arg(emu, 0)?, arg(emu, 1)? as i32, arg(emu, 3)?);
                let p = self.seek_input(h, off, method);
                ret(emu, p.unwrap_or(0xFFFF_FFFF), 16)?
            }
            "GetFileSize" => {
                let h = arg(emu, 0)?;
                let src = self
                    .shared
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .files
                    .get(&h)
                    .map(|e| e.0);
                let size = src.map_or(0xFFFF_FFFF, |s| self.source_bytes(s).len() as u32);
                ret(emu, size, 8)?
            }
            // ---- thread state, read from the snapshot's own TEB
            "TlsGetValue" => {
                let i = arg(emu, 0)?;
                let v = if i < 64 {
                    let teb = emu.fs_base;
                    rd32(emu, teb + 0xE10 + 4 * u64::from(i))?
                } else {
                    0
                };
                ret(emu, v, 4)?
            }
            "TlsSetValue" => {
                let (i, v) = (arg(emu, 0)?, arg(emu, 1)?);
                if i < 64 {
                    let teb = emu.fs_base;
                    wr32(emu, teb + 0xE10 + 4 * u64::from(i), v)?;
                }
                ret(emu, 1, 8)?
            }
            "GetLastError" => {
                let e = emu.win_last_error;
                ret(emu, e, 0)?
            }
            "GetCurrentThreadId" => {
                let teb = emu.fs_base;
                let t = rd32(emu, teb + 0x24)?;
                ret(emu, t, 0)?
            }
            // ---- run-time DLL loading
            "LoadLibraryA" | "LoadLibraryExA" | "LoadLibraryW" | "LoadLibraryExW" => {
                let p = u64::from(arg(emu, 0)?);
                let file = if name.ends_with('W') {
                    wstr(emu, p, 260)?
                } else {
                    cstr(emu, p, 260)?
                };
                // The `Ex` forms take two more arguments (a reserved handle
                // and flags).
                let pop = if name.contains("Ex") { 12 } else { 4 };
                self.load_library(emu, &file, pop)?
            }
            "GetProcAddress" => {
                let (module, what) = (arg(emu, 0)?, arg(emu, 1)?);
                // A module whose code runs here answers from its own export
                // table. Anything else (a system DLL) keeps the emulator's
                // answer: a trampoline for the API of that name.
                if !self.runs_here(module) {
                    return Ok(None);
                }
                let found = if what < 0x1_0000 {
                    self.export_at(emu, module, ImportRef::Ordinal(what as u16), 0)?
                } else {
                    let n = cstr(emu, u64::from(what), 256)?;
                    self.export_at(emu, module, ImportRef::Name(&n), 0)?
                };
                match found {
                    Some(addr) => {
                        emu.win_last_error = 0;
                        ret(emu, addr, 8)?
                    }
                    None => {
                        emu.win_last_error = 127; // ERROR_PROC_NOT_FOUND
                        ret(emu, 0, 8)?
                    }
                }
            }
            "GetModuleHandleA" => {
                let p = arg(emu, 0)?;
                let base = if p == 0 {
                    0x0049_0000
                } else {
                    let n = cstr(emu, u64::from(p), 260)?;
                    self.module_base(&n).unwrap_or(0)
                };
                ret(emu, base, 4)?
            }
            "GetModuleFileNameA" => {
                // The file the process loaded that module from; module 0 is
                // the executable.
                let (module, buf, cap) = (arg(emu, 0)?, arg(emu, 1)?, arg(emu, 2)?);
                let path = {
                    let mods = self
                        .shared
                        .modules
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let m = if module == 0 {
                        mods.first()
                    } else {
                        mods.iter().find(|m| m.base == module)
                    };
                    m.map(|m| m.path.clone()).filter(|p| !p.is_empty())
                };
                match path {
                    Some(p) => {
                        let mut bytes = p.into_bytes();
                        bytes.truncate(cap.saturating_sub(1) as usize);
                        let n = bytes.len() as u32;
                        bytes.push(0);
                        wr(emu, u64::from(buf), &bytes)?;
                        ret(emu, n, 12)?
                    }
                    None => ret(emu, 0, 12)?,
                }
            }
            "GetWindowsDirectoryA" | "GetSystemDirectoryA" => {
                let (buf, cap) = (arg(emu, 0)?, arg(emu, 1)?);
                let path = b"C:\\Windows\0";
                let n = path.len().min(cap as usize);
                wr(emu, u64::from(buf), &path[..n])?;
                ret(emu, n as u32 - 1, 8)?
            }
            "GetPrivateProfileStringA" => {
                // (section, key, default, buffer, size, file)
                let (sec, key, def, buf, cap, file) = (
                    arg(emu, 0)?,
                    arg(emu, 1)?,
                    arg(emu, 2)?,
                    arg(emu, 3)?,
                    arg(emu, 4)?,
                    arg(emu, 5)?,
                );
                let text = |emu: &mut Emulator, p: u32| -> Result<Option<String>> {
                    Ok(if p == 0 {
                        None
                    } else {
                        Some(cstr(emu, u64::from(p), 512)?)
                    })
                };
                let (sec, key, file) = (text(emu, sec)?, text(emu, key)?, text(emu, file)?);
                let found = match (&sec, &key, &file) {
                    (Some(s), Some(k), Some(f)) => self.ini_lookup(f, s, k),
                    _ => None,
                };
                let mut v = match found {
                    Some(v) => v.into_bytes(),
                    None if def == 0 => Vec::new(),
                    None => cstr(emu, u64::from(def), 512)?.into_bytes(),
                };
                v.truncate(cap.saturating_sub(1) as usize);
                let n = v.len() as u32;
                v.push(0);
                if cap > 0 {
                    wr(emu, u64::from(buf), &v)?;
                }
                ret(emu, n, 24)?
            }
            "LoadStringA" => {
                // The module's RT_STRING resource, read from its image in
                // the snapshot; absent means length 0, as on Windows.
                let (inst, id, buf, cap) = (arg(emu, 0)?, arg(emu, 1)?, arg(emu, 2)?, arg(emu, 3)?);
                let base = if inst == 0 { 0x0049_0000 } else { inst };
                let text = load_string(emu, base, id).unwrap_or_default();
                let mut bytes = text.into_bytes();
                bytes.truncate(cap.saturating_sub(1) as usize);
                let n = bytes.len() as u32;
                bytes.push(0);
                if cap > 0 {
                    wr(emu, u64::from(buf), &bytes)?;
                }
                ret(emu, n, 16)?
            }
            "GetPrivateProfileIntA" => {
                let (sec, key, def, file) =
                    (arg(emu, 0)?, arg(emu, 1)?, arg(emu, 2)?, arg(emu, 3)?);
                let (sec, key, file) = (
                    cstr(emu, u64::from(sec), 256)?,
                    cstr(emu, u64::from(key), 256)?,
                    cstr(emu, u64::from(file), 512)?,
                );
                let v = self
                    .ini_lookup(&file, &sec, &key)
                    .and_then(|v| {
                        v.split_whitespace()
                            .next()
                            .and_then(|t| t.parse::<i64>().ok())
                    })
                    .map_or(def, |v| v as u32);
                ret(emu, v, 16)?
            }
            "wsprintfA" => {
                // cdecl, variadic: the caller pops.
                let (buf, fmt) = (arg(emu, 0)?, arg(emu, 1)?);
                let f = cstr(emu, u64::from(fmt), 512)?;
                let out = self.format_printf(emu, &f)?;
                let mut bytes = out.into_bytes();
                let n = bytes.len() as u32;
                bytes.push(0);
                wr(emu, u64::from(buf), &bytes)?;
                ret(emu, n, 0)?
            }
            "WriteFile" => {
                // Nothing is written anywhere; the count says all of it was.
                let (n, out) = (arg(emu, 2)?, arg(emu, 3)?);
                if out != 0 {
                    wr32(emu, u64::from(out), n)?;
                }
                ret(emu, 1, 20)?
            }
            "MulDiv" => {
                let (a, b, c) = (
                    arg(emu, 0)? as i32,
                    arg(emu, 1)? as i32,
                    arg(emu, 2)? as i32,
                );
                let v = if c == 0 {
                    -1
                } else {
                    let p = i64::from(a) * i64::from(b);
                    ((p + i64::from(c) / 2) / i64::from(c)) as i32
                };
                ret(emu, v as u32, 12)?
            }
            _ => return Ok(None),
        };
        Ok(Some(r))
    }

    /// `wsprintfA`: `%d %i %u %x %X %c %s %%`, with `-`, `0`, a width, and
    /// the `l`/`h` size marks (all 32-bit here). Arguments follow the format
    /// string on the stack.
    fn format_printf(&self, emu: &mut Emulator, f: &str) -> Result<String> {
        let mut out = String::new();
        let mut next = 2usize;
        let mut it = f.chars().peekable();
        while let Some(c) = it.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            let (mut left, mut zero, mut width) = (false, false, 0usize);
            while let Some(&n) = it.peek() {
                match n {
                    '-' => left = true,
                    '0' if width == 0 => zero = true,
                    '0'..='9' => width = width * 10 + n.to_digit(10).unwrap() as usize,
                    _ => break,
                }
                it.next();
            }
            while matches!(it.peek(), Some('l' | 'h')) {
                it.next();
            }
            let Some(conv) = it.next() else { break };
            let body = match conv {
                '%' => "%".to_string(),
                'd' | 'i' => {
                    let v = arg(emu, next)? as i32;
                    next += 1;
                    v.to_string()
                }
                'u' => {
                    let v = arg(emu, next)?;
                    next += 1;
                    v.to_string()
                }
                'x' => {
                    let v = arg(emu, next)?;
                    next += 1;
                    format!("{v:x}")
                }
                'X' => {
                    let v = arg(emu, next)?;
                    next += 1;
                    format!("{v:X}")
                }
                'c' => {
                    let v = arg(emu, next)?;
                    next += 1;
                    ((v & 0xFF) as u8 as char).to_string()
                }
                's' => {
                    let p = arg(emu, next)?;
                    next += 1;
                    if p == 0 {
                        "(null)".into()
                    } else {
                        cstr(emu, u64::from(p), 1024)?
                    }
                }
                other => format!("%{other}"),
            };
            let pad = width.saturating_sub(body.len());
            if left {
                out.push_str(&body);
                out.extend(std::iter::repeat(' ').take(pad));
            } else {
                out.extend(std::iter::repeat(if zero { '0' } else { ' ' }).take(pad));
                out.push_str(&body);
            }
        }
        Ok(out)
    }

    fn module_base(&self, name: &str) -> Option<u32> {
        let key = module_key(name);
        let snapshot = self
            .shared
            .modules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|m| module_key(&m.name) == key)
            .map(|m| m.base);
        snapshot.or_else(|| {
            self.shared
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .loaded
                .iter()
                .find(|m| module_key(&m.name) == key)
                .map(|m| m.base)
        })
    }
}

// ---------------------------------------------------- run-time DLL loading

/// The DLLs every Windows machine has and that the OS model answers for: a
/// `LoadLibrary` of one succeeds even though the snapshot does not list it
/// (the emulator answers `GetProcAddress` on it with a trampoline per API).
/// The handle is a fake one, derived from the position here.
const SYSTEM_DLLS: &[&str] = &[
    "kernel32.dll",
    "kernelbase.dll",
    "ntdll.dll",
    "user32.dll",
    "gdi32.dll",
    "advapi32.dll",
    "msvcrt.dll",
    "ole32.dll",
    "oleaut32.dll",
    "shell32.dll",
    "shlwapi.dll",
    "comctl32.dll",
    "comdlg32.dll",
    "version.dll",
    "winmm.dll",
    "ws2_32.dll",
    "imm32.dll",
];

/// A module name as the loader compares it: base name, lower case, `.dll`
/// appended when there is no extension.
fn module_key(name: &str) -> String {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
    let mut key = base.to_ascii_lowercase();
    if !key.contains('.') {
        key.push_str(".dll");
    }
    key
}

/// How deep a chain of DLLs importing DLLs (or forwarding exports) may go.
const MAX_LOAD_DEPTH: usize = 8;

impl SnapOs {
    /// Whether the code of the module at `base` runs in this emulator: a
    /// target module of the snapshot, or a DLL this execution mapped.
    fn runs_here(&self, base: u32) -> bool {
        let target = self
            .shared
            .modules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|m| m.base == base && self.shared.targets.contains(&module_key(&m.name)));
        target
            || self
                .shared
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .loaded
                .iter()
                .any(|m| m.base == base)
    }

    /// The file `name` names among the files the process can see: a bare
    /// name is looked up in the entry module's directory, where `files`
    /// sit, as Windows looks beside the executable first.
    fn find_file(&self, name: &str) -> Option<usize> {
        let normal = name.to_ascii_lowercase().replace('/', "\\");
        let full = if normal.contains('\\') {
            normal
        } else {
            self.shared
                .static_files
                .first()
                .and_then(|f| f.0.rsplit_once('\\'))
                .map(|(dir, _)| format!("{dir}\\{}", module_key(&normal)))
                .unwrap_or_else(|| module_key(&normal))
        };
        self.shared.static_files.iter().position(|f| f.0 == full)
    }

    /// `static_files[index]`, parsed as a PE image (cached).
    fn pe_image(&self, index: usize) -> Result<Arc<PeImage>> {
        let mut cache = self.shared.pes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pe) = cache.get(&index) {
            return Ok(Arc::clone(pe));
        }
        let (path, bytes) = &self.shared.static_files[index];
        let pe = Arc::new(
            PeImage::parse(bytes.clone()).with_context(|| format!("cannot map {path} as a DLL"))?,
        );
        cache.insert(index, Arc::clone(&pe));
        Ok(pe)
    }

    /// The base of a module whose code runs here, by name: a target module
    /// of the snapshot, a DLL already mapped, or (loading it now) a file the
    /// process can see. `None` for anything else, which is a system DLL.
    fn module_for(
        &self,
        emu: &mut Emulator,
        dll: &str,
        depth: usize,
        in_progress: &mut Vec<usize>,
    ) -> Result<Option<u32>> {
        let key = module_key(dll);
        let known = self
            .shared
            .modules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|m| module_key(&m.name) == key && self.shared.targets.contains(&key))
            .map(|m| m.base)
            .or_else(|| {
                self.shared
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .loaded
                    .iter()
                    .find(|m| module_key(&m.name) == key)
                    .map(|m| m.base)
            });
        if known.is_some() {
            return Ok(known);
        }
        let Some(index) = self.find_file(dll) else {
            return Ok(None);
        };
        let (base, entry) = self.map_file(emu, index, depth, in_progress)?;
        // Windows runs a dependency's `DllMain` before the DLL that imports
        // it. Only the DLL `LoadLibrary` named gets the guest thunk here, so
        // a dependency with an entry point stops the run instead of running
        // without its initialisation.
        if entry != 0 && self.shared.run_dll_main {
            bail!(
                "{dll} is mapped as a dependency and has an entry point; running a \
                 dependency's DllMain is not modelled (skip_dll_main / --no-dllmain runs \
                 none of them)"
            );
        }
        Ok(Some(base))
    }

    /// The address of `what` in the module mapped at `base`, following
    /// forwarders. `None`: the module has no such export.
    fn export_at(
        &self,
        emu: &mut Emulator,
        base: u32,
        what: ImportRef,
        depth: usize,
    ) -> Result<Option<u32>> {
        if depth > MAX_LOAD_DEPTH {
            bail!("export forwarding is deeper than {MAX_LOAD_DEPTH} modules");
        }
        let found = find_export(&mut |a, n| rd(emu, u64::from(a), n), base, what)?;
        match found {
            None => Ok(None),
            Some(Export::Address(a)) => Ok(Some(a)),
            Some(Export::Forward(f)) => {
                let Some((dll, target)) = parse_forwarder(&f) else {
                    bail!("export forwarder \"{f}\" is not DLL.Name or DLL.#ordinal");
                };
                self.resolve_export(
                    emu,
                    &format!("{dll}.dll"),
                    target.into(),
                    depth + 1,
                    &mut Vec::new(),
                )
            }
        }
    }

    /// What an import of `what` from `dll` is bound to: the address of the
    /// real export when the DLL's code runs here, a trampoline to the OS
    /// model when it is a system DLL.
    fn resolve_export(
        &self,
        emu: &mut Emulator,
        dll: &str,
        what: ImportRef,
        depth: usize,
        in_progress: &mut Vec<usize>,
    ) -> Result<Option<u32>> {
        match self.module_for(emu, dll, depth, in_progress)? {
            None => Ok(Some(self.inner.import_stub(&what.stub_name()) as u32)),
            Some(base) => self.export_at(emu, base, what, depth),
        }
    }

    /// Map `static_files[index]` into the process: pick an address, lay the
    /// sections out, relocate, bind its imports, set the page protections.
    /// Returns the base and the entry point's address (0 when it has none).
    /// A DLL already mapped is returned as it is.
    fn map_file(
        &self,
        emu: &mut Emulator,
        index: usize,
        depth: usize,
        in_progress: &mut Vec<usize>,
    ) -> Result<(u32, u32)> {
        let path = self.shared.static_files[index].0.clone();
        if let Some(m) = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .loaded
            .iter()
            .find(|m| m.path == path)
        {
            return Ok((m.base, 0));
        }
        if depth > MAX_LOAD_DEPTH {
            bail!("DLLs import each other more than {MAX_LOAD_DEPTH} deep at {path}");
        }
        if in_progress.contains(&index) {
            bail!("{path} is part of an import cycle, which this loader does not model");
        }
        let pe = self.pe_image(index)?;
        if pe.has_tls() {
            bail!(
                "cannot map {path}: it has a TLS directory (thread-local storage is not modelled)"
            );
        }
        let size = u64::from(pe.size_of_image);
        let preferred = pe.image_base;
        let free = preferred >= 0x1_0000
            && u64::from(preferred) + size <= 0x7FFE_0000
            && (0..size)
                .step_by(PE_PAGE as usize)
                .all(|off| !emu.state.page_map.is_mapped(u64::from(preferred) + off));
        let base = if free {
            emu.state.page_map.map_region(
                u64::from(preferred),
                size,
                prot::READ | prot::WRITE,
                true,
            );
            preferred
        } else {
            let b = emu.state.page_map.mmap_anon(size, prot::READ | prot::WRITE);
            if b == 0 || b + size > 0xFFFF_0000 {
                bail!("no room to map {path} ({size:#x} bytes)");
            }
            b as u32
        };
        let mapped = (|| -> Result<()> {
            let mut image = pe.layout();
            pe.relocate(&mut image, base)
                .with_context(|| format!("cannot map {path} at 0x{base:x}"))?;
            in_progress.push(index);
            let linked = pe.link_imports(&mut image, &mut |dll, what| {
                self.resolve_export(emu, dll, what, depth + 1, in_progress)?
                    .with_context(|| {
                        format!(
                            "{path} imports {} from {dll}, which does not export it",
                            what.stub_name()
                        )
                    })
            });
            in_progress.pop();
            linked.with_context(|| format!("cannot link {path}"))?;
            wr_loader(emu, u64::from(base), &image)?;
            for (rva, len, protect) in pe.protections() {
                emu.state.page_map.mprotect(
                    u64::from(base) + u64::from(rva),
                    u64::from(len),
                    emu_prot(protect),
                );
            }
            Ok(())
        })();
        if let Err(e) = mapped {
            emu.state.page_map.unmap_region(u64::from(base), size);
            return Err(e);
        }
        let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
        self.shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .loaded
            .push(SnapModule {
                name,
                path,
                base,
                size: pe.size_of_image,
            });
        let entry = if pe.is_dll && pe.entry_rva != 0 {
            base.wrapping_add(pe.entry_rva)
        } else {
            0
        };
        Ok((base, entry))
    }

    /// `LoadLibrary*`: a module the process has, a file it can see (mapped
    /// now, its entry point called), a system DLL, or a failure.
    fn load_library(&self, emu: &mut Emulator, file: &str, pop: u32) -> Result<HleResult> {
        let key = module_key(file);
        if let Some(base) = self.module_base(&key) {
            return ret(emu, base, pop);
        }
        if let Some(index) = self.find_file(file) {
            let (base, entry) = self.map_file(emu, index, 0, &mut Vec::new())?;
            emu.win_last_error = 0;
            if entry == 0 || !self.shared.run_dll_main {
                return ret(emu, base, pop);
            }
            return self.enter_dll_main(emu, base, entry);
        }
        if let Some(i) = SYSTEM_DLLS.iter().position(|d| *d == key) {
            return ret(emu, 0x7F00_0000 + 0x1_0000 * i as u32, pop);
        }
        emu.win_last_error = 126; // ERROR_MOD_NOT_FOUND
        ret(emu, 0, pop)
    }

    /// Continue `LoadLibraryA` in guest code that calls
    /// `DllMain(base, DLL_PROCESS_ATTACH, NULL)` first and then returns the
    /// module handle to `LoadLibrary`'s caller (NULL when `DllMain` returns
    /// FALSE; the image stays mapped). The stack is exactly as the call to
    /// `LoadLibrary` left it, so the thunk's `ret 4` is that call's return.
    fn enter_dll_main(&self, emu: &mut Emulator, base: u32, entry: u32) -> Result<HleResult> {
        let mut code = Vec::with_capacity(32);
        code.push(0xB8); // mov eax, entry
        code.extend_from_slice(&entry.to_le_bytes());
        code.extend_from_slice(&[0x68, 0, 0, 0, 0]); // push 0   (lpvReserved)
        code.extend_from_slice(&[0x6A, 0x01]); // push 1          (DLL_PROCESS_ATTACH)
        code.push(0x68); // push base                                (hinstDLL)
        code.extend_from_slice(&base.to_le_bytes());
        code.extend_from_slice(&[0xFF, 0xD0]); // call eax         (stdcall: callee pops 12)
        code.extend_from_slice(&[0x85, 0xC0]); // test eax, eax
        code.extend_from_slice(&[0x74, 0x08]); // jz fail
        code.push(0xB8); // mov eax, base
        code.extend_from_slice(&base.to_le_bytes());
        code.extend_from_slice(&[0xC2, 0x04, 0x00]); // ret 4
        code.extend_from_slice(&[0x31, 0xC0]); // fail: xor eax, eax
        code.extend_from_slice(&[0xC2, 0x04, 0x00]); // ret 4
        let page = emu
            .state
            .page_map
            .mmap_anon(u64::from(PE_PAGE), prot::READ | prot::WRITE);
        if page == 0 {
            bail!("no room for the DllMain thunk");
        }
        wr_loader(emu, page, &code)?;
        emu.state
            .page_map
            .mprotect(page, u64::from(PE_PAGE), emu_prot(0x20));
        Ok(HleResult::JumpTo(page))
    }
}

impl OsEnvironment for SnapOs {
    fn patch_imports(&self, state: &mut MachineState, binary: &LoadedBinary) -> Result<()> {
        self.inner.patch_imports(state, binary)
    }

    fn resolve_stub(&self, binary: &LoadedBinary, magic_addr: u64) -> Option<String> {
        self.inner.resolve_stub(binary, magic_addr)
    }

    fn magic_range(&self) -> (u64, u64) {
        self.inner.magic_range()
    }

    fn dispatch_hle(&self, emu: &mut Emulator, func_name: &str) -> Result<HleResult> {
        {
            let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.seen.iter().any(|n| n == func_name) {
                st.seen.push(func_name.to_string());
            }
        }
        static TRACE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        if *TRACE.get_or_init(|| std::env::var_os("FISSION_WINSNAP_TRACE").is_some()) {
            let a: Vec<u32> = (0..6).map(|i| arg(emu, i).unwrap_or(0)).collect();
            let name = if matches!(func_name, "CreateFileA" | "OpenFile" | "_lopen") {
                cstr(emu, u64::from(a[0]), 260).unwrap_or_default()
            } else {
                String::new()
            };
            eprintln!("hle {func_name}({:x?}) {name}", a);
        }
        if let Some(r) = self.handle(emu, func_name)? {
            return Ok(r);
        }
        if let Some(&(_, pop, value)) = CONSTANT.iter().find(|c| c.0 == func_name) {
            return ret(emu, value, pop);
        }
        if let Some(&(_, pop)) = DELEGATED.iter().find(|d| d.0 == func_name) {
            let before = emu.metrics.hle_miss_total();
            let r = self.inner.dispatch_hle(emu, func_name)?;
            if emu.metrics.hle_miss_total() > before {
                bail!("the emulator has no handler for {func_name}");
            }
            // The inner handler answered; the return is ours, with the byte
            // count this table states.
            return match r {
                HleResult::Continue => {
                    let v = emu.read_register_u64(emu.arch.cc.return_reg())? as u32;
                    ret(emu, v, pop)
                }
                other => Ok(other),
            };
        }
        bail!("unmodelled Win32 API: {func_name}")
    }

    fn dispatch_userop(
        &self,
        emu: &mut Emulator,
        userop_name: &str,
        input_vals: &[u64],
        output_size: u32,
    ) -> Result<HleResult> {
        self.inner
            .dispatch_userop(emu, userop_name, input_vals, output_size)
    }

    fn capture_concolic_state(&self) -> Result<Option<Arc<dyn std::any::Any + Send + Sync>>> {
        let state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        Ok(Some(Arc::new(SnapCheckpoint {
            state: state.clone(),
            inner: self.inner.capture_concolic_state()?,
        })))
    }

    fn restore_concolic_state(
        &self,
        snapshot: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Result<()> {
        if let Some(saved) = snapshot.and_then(|s| s.downcast_ref::<SnapCheckpoint>()) {
            *self.shared.state.lock().unwrap_or_else(|e| e.into_inner()) = saved.state.clone();
            self.inner.restore_concolic_state(saved.inner.as_deref())?;
        }
        Ok(())
    }
}

/// Lets the harness keep a handle on the [`SnapOs`] the emulator owns.
struct OsHandle(Arc<SnapOs>);

impl OsEnvironment for OsHandle {
    fn patch_imports(&self, s: &mut MachineState, b: &LoadedBinary) -> Result<()> {
        self.0.patch_imports(s, b)
    }
    fn resolve_stub(&self, b: &LoadedBinary, m: u64) -> Option<String> {
        self.0.resolve_stub(b, m)
    }
    fn magic_range(&self) -> (u64, u64) {
        self.0.magic_range()
    }
    fn dispatch_hle(&self, e: &mut Emulator, n: &str) -> Result<HleResult> {
        self.0.dispatch_hle(e, n)
    }
    fn dispatch_userop(&self, e: &mut Emulator, n: &str, i: &[u64], o: u32) -> Result<HleResult> {
        self.0.dispatch_userop(e, n, i, o)
    }
    fn capture_concolic_state(&self) -> Result<Option<Arc<dyn std::any::Any + Send + Sync>>> {
        self.0.capture_concolic_state()
    }
    fn restore_concolic_state(&self, s: Option<&(dyn std::any::Any + Send + Sync)>) -> Result<()> {
        self.0.restore_concolic_state(s)
    }
}

/// String `id` of the module mapped at `base`: the `RT_STRING` resource,
/// narrowed to ASCII (anything else becomes `?`). `None` when the module has
/// no such string.
fn load_string(emu: &mut Emulator, base: u32, id: u32) -> Option<String> {
    let b = u64::from(base);
    let lfanew = u64::from(rd32(emu, b + 0x3C).ok()?);
    let opt = b + lfanew + 24;
    let rsrc_rva = u64::from(rd32(emu, opt + 96 + 16).ok()?);
    if rsrc_rva == 0 {
        return None;
    }
    let root = b + rsrc_rva;
    // One directory level: the entry whose id is `want`, as the next
    // directory (high bit set) or a data entry.
    let find = |emu: &mut Emulator, dir: u64, want: Option<u32>| -> Option<u32> {
        let named = u32::from(u16::from_le_bytes(
            rd(emu, dir + 12, 2).ok()?.try_into().ok()?,
        ));
        let ids = u32::from(u16::from_le_bytes(
            rd(emu, dir + 14, 2).ok()?.try_into().ok()?,
        ));
        for i in named..named + ids {
            let e = dir + 16 + 8 * u64::from(i);
            let key = rd32(emu, e).ok()?;
            if want.is_none_or(|w| w == key) {
                return rd32(emu, e + 4).ok();
            }
        }
        None
    };
    let by_type = find(emu, root, Some(6))? & 0x7FFF_FFFF;
    let by_name = find(emu, root + u64::from(by_type), Some(id / 16 + 1))? & 0x7FFF_FFFF;
    let leaf = find(emu, root + u64::from(by_name), None)?;
    let data = root + u64::from(leaf);
    let (rva, size) = (
        u64::from(rd32(emu, data).ok()?),
        u64::from(rd32(emu, data + 4).ok()?),
    );
    let mut at = b + rva;
    let end = at + size;
    for i in 0..16 {
        if at + 2 > end {
            return None;
        }
        let len = u64::from(u16::from_le_bytes(rd(emu, at, 2).ok()?.try_into().ok()?));
        at += 2;
        if i == id % 16 {
            let raw = rd(emu, at, (len * 2) as usize).ok()?;
            return Some(
                raw.chunks_exact(2)
                    .map(|c| {
                        let u = u16::from_le_bytes([c[0], c[1]]);
                        if u < 0x80 { u as u8 as char } else { '?' }
                    })
                    .collect(),
            );
        }
        at += len * 2;
    }
    None
}

// ------------------------------------------------------------ import patching

/// Rewrite the import slots of the module at `base` that name a DLL outside
/// `keep` to emulator trampolines. Reads the import directory from the
/// emulator's memory, where the snapshot put the module.
fn patch_module_imports(
    emu: &mut Emulator,
    os: &SnapOs,
    base: u32,
    keep: &[String],
) -> Result<usize> {
    let b = u64::from(base);
    let lfanew = u64::from(rd32(emu, b + 0x3C)?);
    let opt = b + lfanew + 24;
    if rd(emu, opt, 2)? != [0x0B, 0x01] {
        bail!("module at 0x{base:x} is not a PE32 image");
    }
    let import_rva = u64::from(rd32(emu, opt + 96 + 8)?);
    if import_rva == 0 {
        return Ok(0);
    }
    let mut patched = 0;
    for d in 0..512u64 {
        let desc = b + import_rva + d * 20;
        let oft = u64::from(rd32(emu, desc)?);
        let name_rva = u64::from(rd32(emu, desc + 12)?);
        let first = u64::from(rd32(emu, desc + 16)?);
        if name_rva == 0 {
            break;
        }
        let dll = cstr(emu, b + name_rva, 64)?.to_ascii_lowercase();
        if keep.contains(&dll) {
            continue;
        }
        let names = if oft != 0 { oft } else { first };
        for i in 0..4096u64 {
            let entry = rd32(emu, b + names + 4 * i)?;
            if entry == 0 {
                break;
            }
            let api = if entry & 0x8000_0000 != 0 {
                format!("Ordinal_{}", entry & 0xFFFF)
            } else {
                cstr(emu, b + u64::from(entry) + 2, 128)?
            };
            let stub = os.inner.import_stub(&api);
            // The harness is the loader here, not the guest: a captured
            // import table can sit on a read-only page (a loader that
            // protects it after binding), and the guest never writes it.
            emu.state
                .write_ram_unprotected(b + first + 4 * i, &(stub as u32).to_le_bytes())?;
            patched += 1;
        }
    }
    Ok(patched)
}

// ----------------------------------------------------------------- harness

/// Construction options.
#[derive(Debug, Clone)]
pub struct WinSnapOptions {
    /// Instructions one execution may spend.
    pub max_inst_per_exec: u64,
    /// The snapshot's modules whose own code is the target: their imports of
    /// each other stay as the process resolved them, and every other import
    /// is answered by the OS model. File names, as the snapshot lists them.
    pub target_modules: Vec<String>,
    pub map_size_log2: u32,
    /// Read-only files the target may open besides its input, by base name:
    /// the configuration and data files that sit beside it on the real
    /// machine. A file not listed here does not exist.
    ///
    /// `LoadLibrary` finds a DLL here too: a PE file among `files` is mapped
    /// into the process when the target asks for it by name, and a name that
    /// is neither here, nor in the snapshot, nor a system DLL fails to load
    /// (`ERROR_MOD_NOT_FOUND`), as it would on a machine without the file.
    pub files: Vec<(String, Vec<u8>)>,
    /// Do not call the entry point of a DLL that `LoadLibrary` maps. The
    /// default runs it, as Windows does; a `DllMain` that reaches an API this
    /// model lacks stops the run, and this is the way past that.
    pub skip_dll_main: bool,
}

impl Default for WinSnapOptions {
    fn default() -> Self {
        Self {
            max_inst_per_exec: 5_000_000,
            target_modules: Vec::new(),
            map_size_log2: 16,
            files: Vec::new(),
            skip_dll_main: false,
        }
    }
}

/// A restored process, ready to parse inputs.
pub struct WinSnapHarness {
    emu: Emulator,
    os: Arc<SnapOs>,
    checkpoint: ConcolicPathState,
    base_inst: u64,
    max_inst_per_exec: u64,
    sentinel: u64,
    /// The modules whose own code runs, entry module first.
    targets: Vec<String>,
    /// Instructions retired by the last execution.
    pub last_instructions: u64,
    /// The last execution's `eax` at the sentinel (the parser's return value).
    pub last_return: Option<u32>,
    /// The emulator's message when the last execution stopped on an error.
    pub last_error: Option<String>,
    /// The memory fault of the last execution, if it ended in one.
    pub last_fault: Option<fission_emulator::core::GuestFault>,
}

impl WinSnapHarness {
    /// Restore `snapshot` into an emulator.
    ///
    /// The snapshot is the whole machine: the language is the one a 32-bit
    /// Windows process runs in, and every byte of memory, import slots
    /// included, is what the captured process had. Only the slots that name
    /// a system DLL are then pointed at the OS model.
    pub fn build(snapshot: &SnapImage, opts: &WinSnapOptions) -> Result<Self> {
        // The module whose code the snapshot is about to run is a target
        // even when the caller names none.
        let entry_module = snapshot
            .modules
            .iter()
            .find(|m| snapshot.entry >= m.base && snapshot.entry - m.base < m.size)
            .map(|m| m.name.clone());
        let mut targets = opts.target_modules.clone();
        if let Some(name) = entry_module {
            if !targets.iter().any(|t| t.eq_ignore_ascii_case(&name)) {
                targets.insert(0, name);
            }
        }
        let main_name = targets
            .first()
            .context("the snapshot's entry is in no listed module and no target module was named")?
            .clone();
        let main_mod = snapshot
            .module(&main_name)
            .with_context(|| format!("{main_name} is not in the snapshot's module list"))?
            .clone();

        // 1. The captured pages are the machine.
        let mut state = MachineState::new();
        state.page_map.set_64bit(false);
        for r in &snapshot.regions {
            state.page_map.map_region(
                u64::from(r.base),
                u64::from(r.size),
                emu_prot(r.protect),
                true,
            );
            state.write_ram_unprotected(u64::from(r.base), snapshot.region_bytes(r))?;
        }

        // 2. The emulator, with the OS model.
        let keep: Vec<String> = targets.iter().map(|t| t.to_ascii_lowercase()).collect();
        let os = Arc::new(SnapOs {
            inner: WindowsEnv::new(),
            shared: Arc::new(Shared {
                input: Mutex::new(Vec::new()),
                state: Mutex::new(SnapState::default()),
                input_path: Mutex::new(String::new()),
                modules: Mutex::new(snapshot.modules.clone()),
                aliases: snapshot.aliases.clone(),
                targets: keep.clone(),
                run_dll_main: !opts.skip_dll_main,
                pes: Mutex::new(BTreeMap::new()),
                static_files: {
                    let dir = main_mod
                        .path
                        .rsplit_once('\\')
                        .map_or(String::new(), |(d, _)| d.to_string());
                    opts.files
                        .iter()
                        .map(|(n, b)| (format!("{dir}\\{n}").to_ascii_lowercase(), b.clone()))
                        .collect()
                },
            }),
        });
        let mut emu = Emulator::from_image(
            state,
            SNAPSHOT_LANGUAGE,
            "PE",
            Box::new(OsHandle(Arc::clone(&os))),
        )?
        .with_host_stdin(false);
        emu.set_host_stdout_echo(false);

        // 3. Patch only what is a system DLL.
        for t in &targets {
            let m = snapshot
                .module(t)
                .with_context(|| format!("{t} is not in the snapshot's module list"))?
                .clone();
            patch_module_imports(&mut emu, &os, m.base, &keep)?;
        }
        // The file the parser will ask for.
        if snapshot.filespec_path != 0 {
            let p = snapshot
                .read(snapshot.filespec_path, 1)
                .map(|_| ())
                .and(Some(snapshot.filespec_path));
            if let Some(addr) = p {
                let path = cstr(&mut emu, u64::from(addr), 260)?;
                *os.shared
                    .input_path
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = path.to_ascii_lowercase();
            }
        }

        // 4. Registers: the thread's TEB, a fresh stack, the call.
        emu.set_fs_base(u64::from(snapshot.fs_base));
        let stack = emu
            .state
            .page_map
            .mmap_anon(0x10_0000, prot::READ | prot::WRITE);
        if stack == 0 {
            bail!("no room for a stack");
        }
        let sp_reg = emu.arch.sp_reg;
        emu.write_register_u64(sp_reg, (stack + 0x10_0000 - 0x1000) & !0xF)?;
        let sentinel = [0x0F15_5000u64, 0x0F25_5000, 0x0F35_5000]
            .into_iter()
            .find(|&a| !emu.state.page_map.is_mapped(a))
            .context("no unmapped address for the return sentinel")?;
        let sp = emu.read_register_u64(sp_reg)? - 4;
        emu.write_register_u64(sp_reg, sp)?;
        let args: Vec<u64> = snapshot.args.iter().map(|&a| u64::from(a)).collect();
        emu.set_call_frame(&args, sentinel)?;
        emu.pc = u64::from(snapshot.entry);

        emu.add_observer(Box::new(EdgeObserver::new(opts.map_size_log2)));
        let checkpoint = ConcolicPathState::capture(&emu)
            .context("this guest's state cannot be checkpointed")?;
        let base_inst = emu.inst_count;
        Ok(Self {
            emu,
            os,
            checkpoint,
            base_inst,
            max_inst_per_exec: opts.max_inst_per_exec,
            sentinel,
            targets,
            last_instructions: 0,
            last_return: None,
            last_error: None,
            last_fault: None,
        })
    }

    /// The modules whose own code runs, entry module first.
    pub fn target_modules(&self) -> &[String] {
        &self.targets
    }

    /// APIs the last execution called, in order of first call.
    pub fn apis_seen(&self) -> Vec<String> {
        self.os
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .seen
            .clone()
    }

    /// DLLs the last execution mapped at run time with `LoadLibrary`, in load
    /// order (the snapshot's own modules are in [`SnapImage::modules`]).
    pub fn loaded_modules(&self) -> Vec<SnapModule> {
        self.os
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .loaded
            .clone()
    }

    /// Put the machine back at the checkpoint without running it. For
    /// measuring what a restore costs by itself.
    pub fn restore_only(&mut self) -> Result<()> {
        self.checkpoint
            .restore_keeping_translations(&mut self.emu)?;
        Ok(())
    }

    /// `"read"`/`"write"`/`"execute"` and the address of the last fault.
    pub fn fault_summary(&self) -> Option<String> {
        self.last_fault.map(|f| {
            format!(
                "{} of 0x{:x} at pc 0x{:x} ({})",
                match f.access {
                    AccessKind::Read => "read",
                    AccessKind::Write => "write",
                    AccessKind::Execute => "execute",
                },
                f.addr,
                f.pc,
                if f.mapped { "protection" } else { "unmapped" }
            )
        })
    }
}

impl FuzzTarget for WinSnapHarness {
    fn emulator(&mut self) -> &mut Emulator {
        &mut self.emu
    }

    fn last_instructions(&self) -> u64 {
        self.last_instructions
    }

    /// Run the parser once on `input`.
    fn exec(&mut self, input: &[u8]) -> Result<ExecStatus> {
        self.checkpoint
            .restore_keeping_translations(&mut self.emu)?;
        if let Some(edges) = self.observer::<EdgeObserver>() {
            edges.reset();
        }
        {
            let mut slot = self
                .os
                .shared
                .input
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            slot.clear();
            slot.extend_from_slice(input);
        }
        self.emu.metrics.exit_reason = None;
        self.emu.last_fault = None;
        self.emu.max_inst = Some(self.base_inst.saturating_add(self.max_inst_per_exec));
        let decode_errors_before = self.emu.metrics.decode_errors;
        let run = self.emu.run_until_pc(self.sentinel);
        self.last_instructions = self.emu.inst_count.saturating_sub(self.base_inst);
        self.last_return = None;
        self.last_error = None;
        self.last_fault = self.emu.last_fault;
        Ok(match run {
            Ok(RunOutcome::HitBudget) => ExecStatus::Timeout,
            Ok(RunOutcome::Interrupted) => bail!("interrupted"),
            Ok(RunOutcome::Returned) => {
                self.last_return = self
                    .emu
                    .read_register_u64(self.emu.arch.cc.return_reg())
                    .ok()
                    .map(|v| v as u32);
                ExecStatus::Ok
            }
            Ok(_) => ExecStatus::Ok,
            Err(error) => {
                self.last_error = Some(format!("{error:#}"));
                if let Some(fault) = self.emu.last_fault {
                    ExecStatus::Crash(CrashSignature {
                        kind: CrashKind::MemoryFault,
                        pc: fault.pc,
                    })
                } else if self.emu.metrics.decode_errors > decode_errors_before {
                    ExecStatus::Crash(CrashSignature {
                        kind: CrashKind::UndecodableInstruction,
                        pc: self.emu.pc,
                    })
                } else {
                    ExecStatus::EmulatorStop(format!("{error:#}"))
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// An image with one module, one alias and one 4-byte region.
    fn synthetic() -> Vec<u8> {
        let mut d = vec![0u8; HEADER_BYTES];
        let mut put = |at: usize, v: u32| d[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(0, 0x504E_5346);
        put(4, 1);
        put(8, 0x00E2_B000); // fs
        put(12, 0x1C00_26D3); // entry
        put(16, 2); // nargs
        put(20, 7);
        put(24, 9);
        put(36, 0x4C_695C); // filespec path
        put(40, 1); // modules
        put(44, 1); // aliases
        put(48, 0x17C_0004);
        put(52, 0x106_3558);
        put(56, 0xA14);
        // module 0 at 0x400
        d[0x400..0x400 + 5].copy_from_slice(b"A.FLT");
        d[0x400 + 32..0x400 + 36].copy_from_slice(&0x1C00_0000u32.to_le_bytes());
        d[0x400 + 36..0x400 + 40].copy_from_slice(&0x15000u32.to_le_bytes());
        d[0x8000..0x8000 + 11].copy_from_slice(b"C:\\x\\A.FLT\0");
        // region table after the module table
        let t = 0x400 + MODULE_ENTRY;
        d[t..t + 4].copy_from_slice(&1u32.to_le_bytes());
        d[t + 4..t + 8].copy_from_slice(&0x1C00_1000u32.to_le_bytes());
        d[t + 8..t + 12].copy_from_slice(&4u32.to_le_bytes());
        d[t + 12..t + 16].copy_from_slice(&0x20u32.to_le_bytes());
        d.extend_from_slice(&[1, 2, 3, 4]);
        d
    }

    /// The emulator's handlers answer `GetProcAddress` and keep what they
    /// allocate; one execution must not see the previous one's.
    #[test]
    fn a_restore_puts_the_delegated_environment_back() {
        let snapshot = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join("winsnap_fixture.snap");
        let image = SnapImage::load(&snapshot).expect("fixture snapshot");
        let mut harness =
            WinSnapHarness::build(&image, &WinSnapOptions::default()).expect("harness");
        // The import table and the heap are saved and restored together; the
        // heap is the part reachable from here.
        let allocate = |h: &WinSnapHarness| h.os.inner.heap.lock().unwrap().alloc(16);
        harness.restore_only().expect("restore");
        let first = allocate(&harness);
        harness.restore_only().expect("restore");
        assert_eq!(allocate(&harness), first);
    }

    #[test]
    fn parses_header_modules_regions_and_bytes() {
        let img = SnapImage::parse(synthetic()).unwrap();
        assert_eq!((img.fs_base, img.entry), (0x00E2_B000, 0x1C00_26D3));
        assert_eq!(img.args, vec![7, 9]);
        assert_eq!(img.aliases, vec![(0x17C_0004, 0x106_3558, 0xA14)]);
        let m = img.module("a.flt").expect("case-insensitive lookup");
        assert_eq!(
            (m.base, m.size, m.path.as_str()),
            (0x1C00_0000, 0x15000, "C:\\x\\A.FLT")
        );
        assert_eq!(img.regions.len(), 1);
        assert_eq!(img.read(0x1C00_1001, 2), Some(&[2u8, 3][..]));
        assert_eq!(
            img.read(0x1C00_1003, 2),
            None,
            "a read must not leave its region"
        );
    }

    #[test]
    fn rejects_a_snapshot_that_is_not_one_or_is_cut_short() {
        let mut bad_magic = synthetic();
        bad_magic[0] = 0;
        assert!(SnapImage::parse(bad_magic).is_err());
        let mut cut = synthetic();
        cut.truncate(cut.len() - 1);
        assert!(
            SnapImage::parse(cut).is_err(),
            "region bytes shorter than the table says"
        );
        assert!(SnapImage::parse(vec![0; 16]).is_err());
    }

    #[test]
    fn win32_protections_become_emulator_protections() {
        assert_eq!(emu_prot(0x02) & (prot::WRITE | prot::EXEC), 0);
        assert_ne!(emu_prot(0x04) & prot::WRITE, 0);
        assert_ne!(emu_prot(0x20) & prot::EXEC, 0);
        assert_eq!(
            emu_prot(0x20) & prot::WRITE,
            0,
            "PAGE_EXECUTE_READ is not writable"
        );
        assert_ne!(emu_prot(0x40) & (prot::WRITE | prot::EXEC), 0);
    }
}
