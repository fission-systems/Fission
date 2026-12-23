//! A Windows process the tests can snapshot, built from the PE fixtures in
//! `fixtures/` (source: `fixtures/src/winsnap_*.c`, rebuilt by
//! `fixtures/src/build_winsnap.sh`).
//!
//! The "process" is what a loader would leave behind: the host executable
//! and a runtime DLL mapped at their link-time bases (so no relocation is
//! involved), a TEB page, and a data page at `0x1000_0000` that holds the
//! path the host opens. That data page is deliberately where the plugin is
//! linked to load, so the harness has to relocate the plugin.
//!
//! This module reads PE headers on its own (the least a test needs to lay
//! sections out); it does not use the harness's PE code, so what the harness
//! does with the same files is checked against an independent reading.
#![allow(dead_code)]

use std::path::PathBuf;

pub const HOST_BASE: u32 = 0x0040_0000;
pub const RT_BASE: u32 = 0x6A00_0000;
pub const TEB_BASE: u32 = 0x7FFD_0000;
pub const DATA_BASE: u32 = 0x1000_0000;
pub const DATA_SIZE: u32 = 0x1_0000;
pub const PATH_ADDR: u32 = DATA_BASE + 0x100;
pub const INPUT_PATH: &str = "C:\\fix\\in.bin";

pub fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name)
}

pub fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixture_path(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn le16(d: &[u8], at: usize) -> u32 {
    u32::from(u16::from_le_bytes([d[at], d[at + 1]]))
}

fn le32(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}

/// One committed run of pages.
#[derive(Clone)]
pub struct Region {
    pub base: u32,
    pub protect: u32,
    pub bytes: Vec<u8>,
}

#[derive(Clone)]
pub struct Module {
    pub name: String,
    pub path: String,
    pub base: u32,
    pub size: u32,
}

/// A PE32 file read just far enough to lay it out as a loader would.
pub struct Pe {
    pub image_base: u32,
    pub size_of_image: u32,
    pub entry_rva: u32,
    headers: Vec<u8>,
    /// `(rva, virtual size, raw bytes, characteristics)`.
    sections: Vec<(u32, u32, Vec<u8>, u32)>,
}

impl Pe {
    pub fn parse(file: &[u8]) -> Pe {
        let pe = le32(file, 0x3C) as usize;
        assert_eq!(&file[pe..pe + 4], b"PE\0\0");
        let nsec = le16(file, pe + 6) as usize;
        let opt_size = le16(file, pe + 20) as usize;
        let opt = pe + 24;
        assert_eq!(le16(file, opt), 0x10B, "a PE32 fixture");
        let headers_size = le32(file, opt + 60) as usize;
        let mut sections = Vec::new();
        for i in 0..nsec {
            let s = opt + opt_size + i * 40;
            let vsize = le32(file, s + 8);
            let rva = le32(file, s + 12);
            let raw_size = le32(file, s + 16) as usize;
            let raw = le32(file, s + 20) as usize;
            let mut bytes = file[raw..raw + raw_size.min(vsize as usize)].to_vec();
            bytes.resize(vsize as usize, 0);
            sections.push((rva, vsize, bytes, le32(file, s + 36)));
        }
        Pe {
            image_base: le32(file, opt + 28),
            size_of_image: le32(file, opt + 56),
            entry_rva: le32(file, opt + 16),
            headers: file[..headers_size].to_vec(),
            sections,
        }
    }

    /// The image as a loader leaves it, at `base`, sections page-aligned
    /// with their own protections. No relocation: only valid at the link base.
    pub fn regions_at_link_base(&self) -> Vec<Region> {
        let mut out = vec![Region {
            base: self.image_base,
            protect: 0x02,
            bytes: pad(&self.headers),
        }];
        for (rva, _, bytes, ch) in &self.sections {
            let protect = if ch & 0x2000_0000 != 0 {
                0x20
            } else if ch & 0x8000_0000 != 0 {
                0x04
            } else {
                0x02
            };
            out.push(Region {
                base: self.image_base + rva,
                protect,
                bytes: pad(bytes),
            });
        }
        out
    }
}

fn pad(b: &[u8]) -> Vec<u8> {
    let mut v = b.to_vec();
    v.resize(v.len().div_ceil(0x1000) * 0x1000, 0);
    v
}

/// The process.
#[derive(Clone)]
pub struct World {
    pub modules: Vec<Module>,
    pub regions: Vec<Region>,
    pub fs_base: u32,
    pub entry: u32,
    pub args: Vec<u32>,
    pub filespec_path: u32,
}

pub fn world() -> World {
    let host = Pe::parse(&fixture("winsnap_host.exe"));
    let rt = Pe::parse(&fixture("winsnap_rt.dll"));
    assert_eq!(
        host.image_base, HOST_BASE,
        "the fixture is linked to its base"
    );
    assert_eq!(rt.image_base, RT_BASE);
    let mut regions = host.regions_at_link_base();
    regions.extend(rt.regions_at_link_base());
    let mut teb = vec![0u8; 0x1000];
    teb[0x18..0x1C].copy_from_slice(&TEB_BASE.to_le_bytes());
    regions.push(Region {
        base: TEB_BASE,
        protect: 0x04,
        bytes: teb,
    });
    let mut data = vec![0u8; DATA_SIZE as usize];
    let at = (PATH_ADDR - DATA_BASE) as usize;
    data[at..at + INPUT_PATH.len()].copy_from_slice(INPUT_PATH.as_bytes());
    regions.push(Region {
        base: DATA_BASE,
        protect: 0x04,
        bytes: data,
    });
    World {
        modules: vec![
            Module {
                name: "winsnap_host.exe".into(),
                path: "C:\\fix\\winsnap_host.exe".into(),
                base: HOST_BASE,
                size: host.size_of_image,
            },
            Module {
                name: "winsnap_rt.dll".into(),
                path: "C:\\fix\\winsnap_rt.dll".into(),
                base: RT_BASE,
                size: rt.size_of_image,
            },
        ],
        regions,
        fs_base: TEB_BASE,
        entry: HOST_BASE + host.entry_rva,
        args: vec![PATH_ADDR],
        filespec_path: PATH_ADDR,
    }
}

/// `crates/fission-fuzz/fixtures/src/snapimg.c`'s FSNP v1 file for `w`: a 64 KiB header, then
/// every region's bytes in table order.
pub fn fsnp(w: &World) -> Vec<u8> {
    let mut d = vec![0u8; 1 << 16];
    let put = |d: &mut Vec<u8>, at: usize, v: u32| d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    put(&mut d, 0, 0x504E_5346);
    put(&mut d, 4, 1);
    put(&mut d, 8, w.fs_base);
    put(&mut d, 12, w.entry);
    put(&mut d, 16, w.args.len() as u32);
    for (i, a) in w.args.iter().enumerate() {
        put(&mut d, 20 + 4 * i, *a);
    }
    put(&mut d, 36, w.filespec_path);
    put(&mut d, 40, w.modules.len() as u32);
    put(&mut d, 44, 0);
    for (i, m) in w.modules.iter().enumerate() {
        let at = 0x400 + i * 40;
        d[at..at + m.name.len()].copy_from_slice(m.name.as_bytes());
        put(&mut d, at + 32, m.base);
        put(&mut d, at + 36, m.size);
        let p = 0x8000 + i * 264;
        d[p..p + m.path.len()].copy_from_slice(m.path.as_bytes());
    }
    let table = 0x400 + w.modules.len() * 40;
    put(&mut d, table, w.regions.len() as u32);
    for (i, r) in w.regions.iter().enumerate() {
        let at = table + 4 + i * 12;
        put(&mut d, at, r.base);
        put(&mut d, at + 4, r.bytes.len() as u32);
        put(&mut d, at + 8, r.protect);
    }
    for r in &w.regions {
        d.extend_from_slice(&r.bytes);
    }
    d
}

// ------------------------------------------------------------- minidump

pub const STACK_BASE: u32 = 0x00F0_0000;
pub const STACK_SIZE: u32 = 0x1_0000;
/// Where the dumped thread's `ESP` points: `[ret][arg0][arg1]...`.
pub const DUMP_ESP: u32 = STACK_BASE + STACK_SIZE - 0x100;
pub const DUMP_EAX: u32 = 0xAAAA_0001;

/// What a dump writer emits, so one test can ask for each tool's habits.
#[derive(Clone, Copy)]
pub struct DumpShape {
    /// `Memory64List` (`.dump /ma`, `MiniDumpWithFullMemory`) instead of a
    /// `MemoryList` of the same runs.
    pub memory64: bool,
    /// A `MemoryInfoList` carrying each page's protection.
    pub memory_info: bool,
    /// `SystemInfoStream.ProcessorArchitecture`: 0 x86, 9 AMD64.
    pub arch: u16,
}

impl DumpShape {
    pub const FULL: DumpShape = DumpShape {
        memory64: true,
        memory_info: true,
        arch: 0,
    };
}

/// The dumped process: `world()` plus a stack with the call frame the
/// capture moment had (`ret`, then the path argument).
pub fn dump_world() -> World {
    let mut w = world();
    let mut stack = vec![0u8; STACK_SIZE as usize];
    let at = (DUMP_ESP - STACK_BASE) as usize;
    stack[at..at + 4].copy_from_slice(&0x0040_1234u32.to_le_bytes()); // return address
    stack[at + 4..at + 8].copy_from_slice(&PATH_ADDR.to_le_bytes()); // arg 0
    w.regions.push(Region {
        base: STACK_BASE,
        protect: 0x04,
        bytes: stack,
    });
    w
}

/// A user-mode minidump of `w`, laid out as `minidumpapiset.h` describes it:
/// header, then streams, then memory. `tid` names the one thread.
pub fn minidump(w: &World, shape: DumpShape, tid: u32) -> Vec<u8> {
    fn put32(d: &mut Vec<u8>, v: u32) {
        d.extend_from_slice(&v.to_le_bytes());
    }
    fn put64(d: &mut Vec<u8>, v: u64) {
        d.extend_from_slice(&v.to_le_bytes());
    }
    fn at32(d: &mut [u8], at: usize, v: u32) {
        d[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    let nstreams = 4 + usize::from(shape.memory_info);
    let mut d = Vec::new();
    // MINIDUMP_HEADER (32 bytes)
    put32(&mut d, 0x504D_444D);
    put32(&mut d, 0xA793);
    put32(&mut d, nstreams as u32);
    put32(&mut d, 32); // StreamDirectoryRva
    put32(&mut d, 0);
    put32(&mut d, 0);
    put64(&mut d, 0);
    // The directory is filled in once the streams exist.
    let dir_at = d.len();
    d.resize(dir_at + 12 * nstreams, 0);
    let mut entries: Vec<(u32, u32, u32)> = Vec::new();
    let mut stream = |d: &mut Vec<u8>, kind: u32, body: Vec<u8>| {
        while d.len() % 4 != 0 {
            d.push(0);
        }
        entries.push((kind, body.len() as u32, d.len() as u32));
        d.extend_from_slice(&body);
    };

    // SystemInfoStream (56 bytes; only the architecture matters)
    let mut sys = vec![0u8; 56];
    sys[0..2].copy_from_slice(&shape.arch.to_le_bytes());
    stream(&mut d, 7, sys);

    // ModuleListStream: names are MINIDUMP_STRINGs placed first.
    let mut name_rvas = Vec::new();
    for m in &w.modules {
        while d.len() % 4 != 0 {
            d.push(0);
        }
        name_rvas.push(d.len() as u32);
        let units: Vec<u16> = m.path.encode_utf16().collect();
        put32(&mut d, (units.len() * 2) as u32);
        for u in units {
            d.extend_from_slice(&u.to_le_bytes());
        }
        d.extend_from_slice(&[0, 0]);
    }
    let mut mods = Vec::new();
    put32(&mut mods, w.modules.len() as u32);
    for (m, name) in w.modules.iter().zip(&name_rvas) {
        let mut e = vec![0u8; 108];
        e[0..8].copy_from_slice(&u64::from(m.base).to_le_bytes());
        e[8..12].copy_from_slice(&m.size.to_le_bytes());
        e[20..24].copy_from_slice(&name.to_le_bytes());
        mods.extend_from_slice(&e);
    }
    stream(&mut d, 4, mods);

    // ThreadListStream: one thread; its x86 CONTEXT (716 bytes) comes first.
    let mut ctx = vec![0u8; 716];
    ctx[0..4].copy_from_slice(&0x0001_003Fu32.to_le_bytes()); // CONTEXT_i386 | ALL
    ctx[176..180].copy_from_slice(&DUMP_EAX.to_le_bytes()); // Eax
    ctx[184..188].copy_from_slice(&w.entry.to_le_bytes()); // Eip
    ctx[196..200].copy_from_slice(&DUMP_ESP.to_le_bytes()); // Esp
    while d.len() % 4 != 0 {
        d.push(0);
    }
    let ctx_rva = d.len() as u32;
    d.extend_from_slice(&ctx);
    let mut th = Vec::new();
    put32(&mut th, 1);
    put32(&mut th, tid);
    put32(&mut th, 0); // suspend
    put32(&mut th, 0); // priority class
    put32(&mut th, 0); // priority
    put64(&mut th, u64::from(w.fs_base)); // Teb
    put64(&mut th, u64::from(STACK_BASE)); // Stack.StartOfMemoryRange
    put32(&mut th, 0); // Stack.Memory.DataSize (the stack is in the memory stream)
    put32(&mut th, 0);
    put32(&mut th, ctx.len() as u32);
    put32(&mut th, ctx_rva);
    stream(&mut d, 3, th);

    // Memory: the data first, then the descriptors that point at it.
    let mut data_rvas = Vec::new();
    if !shape.memory64 {
        for r in &w.regions {
            while d.len() % 4 != 0 {
                d.push(0);
            }
            data_rvas.push(d.len() as u32);
            d.extend_from_slice(&r.bytes);
        }
    }
    while d.len() % 4 != 0 {
        d.push(0);
    }
    if shape.memory64 {
        // One run of bytes after the descriptors, at BaseRva.
        let mut body = Vec::new();
        put64(&mut body, w.regions.len() as u64);
        let header = body.len() + 8 + 16 * w.regions.len();
        let mut blob_at = d.len() + header;
        while blob_at % 4 != 0 {
            blob_at += 1;
        }
        let pad = blob_at - (d.len() + header);
        put64(&mut body, blob_at as u64);
        for r in &w.regions {
            put64(&mut body, u64::from(r.base));
            put64(&mut body, r.bytes.len() as u64);
        }
        body.extend(std::iter::repeat_n(0, pad));
        for r in &w.regions {
            body.extend_from_slice(&r.bytes);
        }
        stream(&mut d, 9, body);
    } else {
        let mut body = Vec::new();
        put32(&mut body, w.regions.len() as u32);
        for (r, rva) in w.regions.iter().zip(&data_rvas) {
            put64(&mut body, u64::from(r.base));
            put32(&mut body, r.bytes.len() as u32);
            put32(&mut body, *rva);
        }
        stream(&mut d, 5, body);
    }

    if shape.memory_info {
        // MINIDUMP_MEMORY_INFO_LIST: 16-byte header, 48-byte entries.
        let mut body = Vec::new();
        put32(&mut body, 16);
        put32(&mut body, 48);
        put64(&mut body, w.regions.len() as u64);
        for r in &w.regions {
            put64(&mut body, u64::from(r.base)); // BaseAddress
            put64(&mut body, u64::from(r.base)); // AllocationBase
            put32(&mut body, r.protect); // AllocationProtect
            put32(&mut body, 0);
            put64(&mut body, r.bytes.len() as u64); // RegionSize
            put32(&mut body, 0x1000); // State: MEM_COMMIT
            put32(&mut body, r.protect); // Protect
            put32(&mut body, 0x20000); // Type: MEM_PRIVATE
            put32(&mut body, 0);
        }
        stream(&mut d, 16, body);
    }

    for (i, (kind, size, rva)) in entries.iter().enumerate() {
        let at = dir_at + 12 * i;
        at32(&mut d, at, *kind);
        at32(&mut d, at + 4, *size);
        at32(&mut d, at + 8, *rva);
    }
    d
}
