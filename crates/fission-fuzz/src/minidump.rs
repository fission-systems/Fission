//! A user-mode Windows minidump as the starting point of a snapshot run.
//!
//! `cdb`'s `.dump /ma`, `procdump -ma` and `MiniDumpWriteDump` with
//! `MiniDumpWithFullMemory` (and `MiniDumpWithFullMemoryInfo`, which adds the
//! page protections) all write this container. [`snapshot_from_minidump`]
//! turns one into the [`SnapImage`] the harness already restores, so a real
//! application can be snapshotted without the Windows-side capture tool
//! (`crates/fission-fuzz/fixtures/src/snapimg.c`): break at the function that parses the input,
//! write the dump, and point the harness at it.
//!
//! The dump supplies the memory (every captured range, with its
//! protection), the module list, the TEB of one thread, and that thread's
//! `EIP` and stack. As with the capture tool, the harness *calls* `EIP` as a
//! stdcall on a fresh stack and runs until it returns: the arguments are the
//! dwords above the return address at the dump's `ESP`, and no register other
//! than `ESP` and `EIP` is restored. That is exactly right for a dump taken
//! at the entry of a function whose arguments are on the stack; a function
//! that takes `this` in `ECX` or reads `EBX`/`ESI`/`EDI` set by its caller is
//! not covered, and neither is a dump taken in the middle of a function.
//!
//! Only 32-bit x86 contexts are read. A 32-bit process dumped by a 64-bit
//! tool is a WOW64 dump: its thread contexts are the 64-bit ones, and the
//! 32-bit register state is somewhere else, so it is refused by name rather
//! than read wrongly. Take the dump with a 32-bit debugger (`cdb` from the
//! x86 Windows SDK) or from inside the process.
//!
//! Layout, from the Windows SDK's `minidumpapiset.h`: a 32-byte header; a
//! directory of 12-byte entries (`type`, `size`, `rva`); streams
//! `SystemInfo` (7), `ModuleList` (4, 108-byte entries), `ThreadList` (3,
//! 48-byte entries), `MemoryList` (5, 16-byte descriptors), `Memory64List`
//! (9, one run of bytes after the descriptors) and `MemoryInfoList` (16,
//! 48-byte entries). The container offsets were checked against a dump
//! written by Crashpad; the x86 `CONTEXT` offsets are the standard `winnt.h`
//! ones. Every offset and count is range-checked before it is followed, so a
//! hostile dump can be refused but not read out of bounds.

use crate::winsnap::{SnapImage, SnapModule};
use anyhow::{Context, Result, bail};

const STREAM_THREADS: u32 = 3;
const STREAM_MODULES: u32 = 4;
const STREAM_MEMORY: u32 = 5;
const STREAM_SYSTEM_INFO: u32 = 7;
const STREAM_MEMORY64: u32 = 9;
const STREAM_MEMORY_INFO: u32 = 16;

const MAX_STREAMS: u32 = 4096;
const MAX_ENTRIES: u64 = 1 << 20;
/// Modules a dump may list. Each carries a path of up to 1040 UTF-16 units,
/// and many entries can name the same one, so the count is what bounds the
/// memory the list costs; a 32-bit process has a few hundred.
const MAX_MODULES: u64 = 4096;
const MEM_COMMIT: u32 = 0x1000;
const PAGE_NOACCESS: u32 = 0x01;
const PAGE_GUARD: u32 = 0x100;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
/// Dwords above the return address recorded as arguments (the capture tool's
/// limit).
const MAX_ARGS: usize = 4;

/// What the dump cannot say and the caller must.
#[derive(Debug, Clone, Default)]
pub struct MinidumpOptions {
    /// Thread to start from; the first thread in the dump when `None`.
    pub thread_id: Option<u32>,
    /// Address to call; the thread's `EIP` when `None`.
    pub entry: Option<u32>,
    /// The stdcall arguments; the dwords above the return address at `ESP`
    /// when `None`.
    pub args: Option<Vec<u32>>,
    /// Address of the ANSI path of the file the parser opens, which the
    /// harness replaces with the fuzz input; 0 when it is given another way.
    pub filespec_path: u32,
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn slice(&self, at: u64, len: u64) -> Result<&'a [u8]> {
        let end = at.checked_add(len).context("minidump offset overflows")?;
        match self.0.get(at as usize..end as usize) {
            Some(s) if end <= self.0.len() as u64 => Ok(s),
            _ => bail!(
                "minidump is cut short: 0x{at:x}..0x{end:x} of {} bytes",
                self.0.len()
            ),
        }
    }
    fn u16(&self, at: u64) -> Result<u32> {
        let b = self.slice(at, 2)?;
        Ok(u32::from(u16::from_le_bytes([b[0], b[1]])))
    }
    fn u32(&self, at: u64) -> Result<u32> {
        let b = self.slice(at, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&self, at: u64) -> Result<u64> {
        let b = self.slice(at, 8)?;
        Ok(u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }
    /// `MINIDUMP_STRING`: a byte length, then UTF-16LE without a terminator.
    fn string(&self, at: u64) -> Result<String> {
        let len = u64::from(self.u32(at)?);
        if len > 2080 || len % 2 != 0 {
            bail!("minidump string at 0x{at:x} has length {len}");
        }
        let units: Vec<u16> = self
            .slice(at + 4, len)?
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Ok(String::from_utf16_lossy(&units))
    }
}

/// An address that must fit a 32-bit process.
fn addr32(v: u64, what: &str) -> Result<u32> {
    u32::try_from(v).with_context(|| format!("{what} 0x{v:x} does not fit a 32-bit process"))
}

/// One captured run: `(base, bytes)`.
type Run<'a> = (u32, &'a [u8]);

/// A run of committed pages and its `PAGE_*` protection, from
/// `MemoryInfoList`.
struct Info {
    base: u64,
    size: u64,
    protect: u32,
}

pub fn snapshot_from_minidump(data: &[u8], opts: &MinidumpOptions) -> Result<SnapImage> {
    let f = Bytes(data);
    if f.u32(0)? != 0x504D_444D {
        bail!("not a minidump (no MDMP signature)");
    }
    if f.u32(4)? & 0xFFFF != 0xA793 {
        bail!("minidump version 0x{:x} is not 0xa793", f.u32(4)? & 0xFFFF);
    }
    let nstreams = f.u32(8)?;
    if nstreams > MAX_STREAMS {
        bail!("minidump lists {nstreams} streams");
    }
    let dir = u64::from(f.u32(12)?);
    let mut streams = Vec::new();
    for i in 0..u64::from(nstreams) {
        let at = dir + 12 * i;
        let (kind, size, rva) = (f.u32(at)?, f.u32(at + 4)?, f.u32(at + 8)?);
        f.slice(u64::from(rva), u64::from(size))
            .with_context(|| format!("stream type {kind}"))?;
        streams.push((kind, u64::from(rva), u64::from(size)));
    }
    let stream = |kind: u32| streams.iter().find(|s| s.0 == kind).map(|s| (s.1, s.2));

    // ---- what machine
    let (sys, _) = stream(STREAM_SYSTEM_INFO).context("minidump has no SystemInfoStream")?;
    match f.u16(sys)? {
        0 => {}
        9 => bail!(
            "this is a 64-bit view of the process (processor architecture AMD64): a 32-bit \
             process dumped by a 64-bit tool is a WOW64 dump, whose thread contexts are not \
             the 32-bit ones; dump it with a 32-bit debugger or from inside the process"
        ),
        a => bail!("minidump processor architecture {a} is not x86"),
    }

    // ---- modules
    let (rva, _) = stream(STREAM_MODULES).context("minidump has no ModuleListStream")?;
    let count = u64::from(f.u32(rva)?);
    if count > MAX_MODULES {
        bail!("minidump lists {count} modules, more than the {MAX_MODULES} this reader accepts");
    }
    let mut modules = Vec::new();
    for i in 0..count {
        let at = rva + 4 + 108 * i;
        let path = f.string(u64::from(f.u32(at + 20)?))?;
        modules.push(SnapModule {
            name: path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string(),
            path,
            base: addr32(f.u64(at)?, "module base")?,
            size: f.u32(at + 8)?,
        });
    }

    // ---- the thread to start from
    let (rva, _) = stream(STREAM_THREADS).context("minidump has no ThreadListStream")?;
    let count = u64::from(f.u32(rva)?);
    if count == 0 || count > MAX_ENTRIES {
        bail!("minidump lists {count} threads");
    }
    let mut chosen = None;
    for i in 0..count {
        let at = rva + 4 + 48 * i;
        let tid = f.u32(at)?;
        if opts.thread_id.is_none_or(|t| t == tid) {
            chosen = Some(at);
            break;
        }
    }
    let at = chosen.with_context(|| {
        format!(
            "thread {:?} is not in the minidump",
            opts.thread_id.unwrap_or(0)
        )
    })?;
    let fs_base = addr32(f.u64(at + 16)?, "TEB address")?;
    let (ctx_size, ctx_rva) = (u64::from(f.u32(at + 40)?), u64::from(f.u32(at + 44)?));
    // `winnt.h` x86 CONTEXT: ContextFlags at 0, Eip at 184, Esp at 196.
    if ctx_size < 200 {
        bail!("thread context is {ctx_size} bytes: not an x86 CONTEXT (716)");
    }
    if f.u32(ctx_rva)? & 0x0001_0000 == 0 {
        bail!(
            "thread context flags 0x{:x} are not CONTEXT_i386",
            f.u32(ctx_rva)?
        );
    }
    let (eip, esp) = (f.u32(ctx_rva + 184)?, f.u32(ctx_rva + 196)?);

    // ---- memory
    let mut runs: Vec<Run> = Vec::new();
    if let Some((rva, _)) = stream(STREAM_MEMORY) {
        let count = u64::from(f.u32(rva)?);
        if count > MAX_ENTRIES {
            bail!("minidump lists {count} memory ranges");
        }
        for i in 0..count {
            let at = rva + 4 + 16 * i;
            let (start, size, data_rva) = (f.u64(at)?, f.u32(at + 8)?, f.u32(at + 12)?);
            runs.push((
                addr32(start, "memory range")?,
                f.slice(u64::from(data_rva), u64::from(size))?,
            ));
        }
    }
    if let Some((rva, _)) = stream(STREAM_MEMORY64) {
        let count = f.u64(rva)?;
        let mut next = f.u64(rva + 8)?;
        if count > MAX_ENTRIES {
            bail!("minidump lists {count} memory ranges");
        }
        for i in 0..count {
            let at = rva + 16 + 16 * i;
            let (start, size) = (f.u64(at)?, f.u64(at + 8)?);
            runs.push((addr32(start, "memory range")?, f.slice(next, size)?));
            next += size;
        }
    }
    if runs.is_empty() {
        bail!("minidump has no memory (take it with full memory: `.dump /ma`)");
    }
    // A dump stores each captured byte once, at one address. Descriptors
    // that share file bytes would copy them once per descriptor, and ranges
    // that share addresses would map a page twice: neither is a dump a
    // Windows writer produces, and the first is how a small file asks for
    // gigabytes.
    runs.sort_by_key(|r| r.0);
    for w in runs.windows(2) {
        let end = u64::from(w[0].0) + w[0].1.len() as u64;
        if end > u64::from(w[1].0) {
            bail!("memory ranges at 0x{:x} and 0x{:x} overlap", w[0].0, w[1].0);
        }
    }
    let captured: u64 = runs.iter().map(|r| r.1.len() as u64).sum();
    if captured > data.len() as u64 {
        bail!(
            "memory ranges hold {captured} bytes but the file has {}: descriptors share bytes",
            data.len()
        );
    }
    let infos = match stream(STREAM_MEMORY_INFO) {
        Some((rva, _)) => {
            let (head, entry, count) = (
                u64::from(f.u32(rva)?),
                u64::from(f.u32(rva + 4)?),
                f.u64(rva + 8)?,
            );
            if entry < 40 || count > MAX_ENTRIES {
                bail!("MemoryInfoList has {count} entries of {entry} bytes");
            }
            let mut v = Vec::new();
            for i in 0..count {
                let at = rva + head + entry * i;
                if f.u32(at + 32)? == MEM_COMMIT {
                    v.push(Info {
                        base: f.u64(at)?,
                        size: f.u64(at + 24)?,
                        protect: f.u32(at + 36)?,
                    });
                }
            }
            v.sort_by_key(|i: &Info| i.base);
            for w in v.windows(2) {
                if w[0].base.saturating_add(w[0].size) > w[1].base {
                    bail!(
                        "MemoryInfoList entries at 0x{:x} and 0x{:x} overlap",
                        w[0].base,
                        w[1].base
                    );
                }
            }
            Some(v)
        }
        None => None,
    };
    // Module images by base, for the dump that records no protections.
    let mut images: Vec<(u64, u64)> = modules
        .iter()
        .map(|m| (u64::from(m.base), u64::from(m.base) + u64::from(m.size)))
        .collect();
    images.sort_unstable();

    // ---- regions: each captured run, cut at protection boundaries
    let mut regions: Vec<(u32, u32, Vec<u8>)> = Vec::new();
    for (base, bytes) in &runs {
        let (lo, hi) = (u64::from(*base), u64::from(*base) + bytes.len() as u64);
        if hi > 0x1_0000_0000 {
            bail!("memory range 0x{lo:x}..0x{hi:x} is above 4 GiB");
        }
        let piece = |a: u64, b: u64, protect: u32, out: &mut Vec<(u32, u32, Vec<u8>)>| {
            let (a, b) = (a.max(lo), b.min(hi));
            // A no-access or guard page faults on touch; leaving it unmapped
            // faults the same way.
            if a < b && protect & (PAGE_NOACCESS | PAGE_GUARD) == 0 {
                out.push((
                    a as u32,
                    protect,
                    bytes[(a - lo) as usize..(b - lo) as usize].to_vec(),
                ));
            }
        };
        match &infos {
            // Both lists are sorted and neither overlaps itself: start at the
            // first entry that ends above the run, stop at the first that
            // starts at or past its end.
            Some(infos) => {
                let first = infos.partition_point(|i| i.base.saturating_add(i.size) <= lo);
                for i in infos[first..].iter().take_while(|i| i.base < hi) {
                    piece(
                        i.base,
                        i.base.saturating_add(i.size),
                        i.protect,
                        &mut regions,
                    );
                }
            }
            // No protections recorded: code cannot be told from data, so
            // module images are executable and everything else is not.
            None => {
                let below = images.partition_point(|m| m.0 <= lo);
                let image = below
                    .checked_sub(1)
                    .map(|i| images[i])
                    .filter(|m| hi <= m.1);
                let protect = if image.is_some() {
                    PAGE_EXECUTE_READWRITE
                } else {
                    PAGE_READWRITE
                };
                piece(lo, hi, protect, &mut regions);
            }
        }
    }
    regions.sort_by_key(|r| r.0);

    // ---- the call: arguments are the dwords above the return address
    let stack = |at: u32, n: usize| -> Option<&[u8]> {
        runs.iter().find_map(|(b, bytes)| {
            let off = at.checked_sub(*b)? as usize;
            bytes.get(off..off.checked_add(n)?)
        })
    };
    let args = match &opts.args {
        Some(a) => a.clone(),
        None => (0..MAX_ARGS)
            .map_while(|i| {
                stack(esp.wrapping_add(4 + 4 * i as u32), 4)
                    .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            })
            .collect(),
    };
    Ok(SnapImage::from_parts(
        fs_base,
        opts.entry.unwrap_or(eip),
        args,
        opts.filespec_path,
        modules,
        regions,
    ))
}
