//! A Windows process the tests can snapshot, built from the PE fixtures in
//! `testdata/` (source: `testdata/src/winsnap_*.c`, rebuilt by
//! `testdata/src/build_winsnap.sh`).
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
        .join("testdata")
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
    assert_eq!(host.image_base, HOST_BASE, "the fixture is linked to its base");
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

/// `tools/winsnap/snapimg.c`'s FSNP v1 file for `w`: a 64 KiB header, then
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
