//! A PE32 image, mapped the way the Windows loader maps it.
//!
//! The emulator-free half of `LoadLibrary` for the snapshot harness
//! ([`crate::winsnap`]): read a PE32 file, lay its sections out at their
//! RVAs, apply base relocations for the address it lands at, fill the import
//! address table from a resolver the caller supplies, and look an export up
//! by name or ordinal in an image that is already in memory. Nothing here
//! touches the emulator, so each step is checked against the fixture files on
//! its own.
//!
//! What it refuses, loudly, because answering "loaded" would be a guess:
//! PE32+ images, a base relocation type other than `HIGHLOW`/`ABSOLUTE`, a
//! TLS directory (the loader would have to set up thread-local storage), an
//! image that must move but has no relocations, and sub-page section
//! alignment. A file that is not a PE at all, or is cut short, is an error
//! naming what is wrong. Every offset taken from the file is range-checked
//! before it is followed, so a hostile file can fail a load but not index
//! outside the image.

use anyhow::{Result, bail};

pub const PAGE: u32 = 0x1000;
/// Largest image this loader maps: the plugins this targets are well under it.
const MAX_IMAGE: u32 = 64 << 20;
const MAX_SECTIONS: usize = 96;
const MAX_IMPORT_DLLS: usize = 1024;
const MAX_THUNKS: usize = 1 << 16;
const MAX_EXPORTS: u32 = 1 << 17;

const DIR_IMPORT: usize = 1;
const DIR_RELOC: usize = 5;
const DIR_TLS: usize = 9;

/// What an import or a `GetProcAddress` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportRef<'a> {
    Name(&'a str),
    Ordinal(u16),
}

impl ImportRef<'_> {
    /// The key the emulator's import-stub table uses for an API with no body
    /// of its own.
    pub fn stub_name(&self) -> String {
        match self {
            ImportRef::Name(n) => (*n).to_string(),
            ImportRef::Ordinal(o) => format!("Ordinal_{o}"),
        }
    }
}

/// Where an export points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Export {
    Address(u32),
    /// `"OTHER.Func"` or `"OTHER.#12"`: the export lives in another DLL.
    Forward(String),
}

#[derive(Debug, Clone)]
struct Section {
    rva: u32,
    /// Bytes the section occupies in memory.
    vsize: u32,
    raw_off: u32,
    raw_size: u32,
    chars: u32,
}

/// A parsed PE32 file.
#[derive(Debug, Clone)]
pub struct PeImage {
    data: Vec<u8>,
    pub image_base: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    /// `AddressOfEntryPoint`; 0 when the image has none.
    pub entry_rva: u32,
    pub is_dll: bool,
    sections: Vec<Section>,
    /// `(rva, size)` of the 16 data directories.
    dirs: [(u32, u32); 16],
}

fn u16_at(d: &[u8], at: usize) -> Result<u32> {
    match d.get(at..at + 2) {
        Some(b) => Ok(u32::from(u16::from_le_bytes([b[0], b[1]]))),
        None => bail!("PE file is cut short at offset 0x{at:x}"),
    }
}

fn u32_at(d: &[u8], at: usize) -> Result<u32> {
    match d.get(at..at + 4) {
        Some(b) => Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]])),
        None => bail!("PE file is cut short at offset 0x{at:x}"),
    }
}

fn align_up(v: u32, to: u32) -> Option<u32> {
    v.checked_add(to - 1).map(|x| x & !(to - 1))
}

/// A NUL-terminated name at `rva` in a laid-out image, at most `max` bytes.
fn name_at(image: &[u8], rva: u32, max: usize) -> Result<String> {
    let start = rva as usize;
    let Some(tail) = image.get(start..) else {
        bail!("name at RVA 0x{rva:x} is outside the image");
    };
    let tail = &tail[..tail.len().min(max)];
    let Some(end) = tail.iter().position(|&b| b == 0) else {
        bail!("name at RVA 0x{rva:x} is not terminated");
    };
    Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
}

impl PeImage {
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        if data.get(..2) != Some(b"MZ") {
            bail!("not a PE file (no MZ header)");
        }
        let pe = u32_at(&data, 0x3C)? as usize;
        if data.get(pe..pe + 4) != Some(b"PE\0\0") {
            bail!("not a PE file (no PE signature at 0x{pe:x})");
        }
        let machine = u16_at(&data, pe + 4)?;
        if machine != 0x014C {
            bail!("machine 0x{machine:x} is not x86 (0x14c)");
        }
        let nsec = u16_at(&data, pe + 6)? as usize;
        let opt_size = u16_at(&data, pe + 20)? as usize;
        let characteristics = u16_at(&data, pe + 22)?;
        let opt = pe + 24;
        match u16_at(&data, opt)? {
            0x010B => {}
            0x020B => bail!("PE32+ (64-bit) images are not supported"),
            m => bail!("optional header magic 0x{m:x} is not PE32"),
        }
        if nsec > MAX_SECTIONS {
            bail!("{nsec} sections is more than the {MAX_SECTIONS} this loader accepts");
        }
        let section_align = u32_at(&data, opt + 32)?;
        let size_of_image = u32_at(&data, opt + 56)?;
        let size_of_headers = u32_at(&data, opt + 60)?;
        if section_align < PAGE || !section_align.is_power_of_two() {
            bail!("section alignment 0x{section_align:x} is below a page: not supported");
        }
        if size_of_image == 0 || size_of_image > MAX_IMAGE || size_of_image % PAGE != 0 {
            bail!("SizeOfImage 0x{size_of_image:x} is not a page-multiple up to 0x{MAX_IMAGE:x}");
        }
        if size_of_headers > size_of_image || size_of_headers as usize > data.len() {
            bail!(
                "headers (0x{size_of_headers:x} bytes) extend past the file ({} bytes)",
                data.len()
            );
        }
        let ndirs = (u32_at(&data, opt + 92)? as usize).min(16);
        if opt + 96 + 8 * ndirs > data.len() {
            bail!("data directories extend past the file");
        }
        let mut dirs = [(0u32, 0u32); 16];
        for (i, d) in dirs.iter_mut().enumerate().take(ndirs) {
            *d = (
                u32_at(&data, opt + 96 + 8 * i)?,
                u32_at(&data, opt + 100 + 8 * i)?,
            );
        }
        let table = opt + opt_size;
        let mut sections = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let s = table + i * 40;
            let virtual_size = u32_at(&data, s + 8)?;
            let raw_size = u32_at(&data, s + 16)?;
            let section = Section {
                rva: u32_at(&data, s + 12)?,
                vsize: if virtual_size == 0 {
                    raw_size
                } else {
                    virtual_size
                },
                raw_off: u32_at(&data, s + 20)?,
                raw_size,
                chars: u32_at(&data, s + 36)?,
            };
            let Some(end) = section.rva.checked_add(section.vsize) else {
                bail!("section {i} wraps the address space");
            };
            if section.rva < size_of_headers || end > size_of_image {
                bail!(
                    "section {i} (RVA 0x{:x}..0x{end:x}) is outside the image",
                    section.rva
                );
            }
            let raw_end = u64::from(section.raw_off) + u64::from(section.raw_size);
            if section.raw_size != 0 && raw_end > data.len() as u64 {
                bail!(
                    "section {i}'s raw data (to 0x{raw_end:x}) extends past the file ({} bytes)",
                    data.len()
                );
            }
            sections.push(section);
        }
        Ok(Self {
            image_base: u32_at(&data, opt + 28)?,
            entry_rva: u32_at(&data, opt + 16)?,
            is_dll: characteristics & 0x2000 != 0,
            size_of_image,
            size_of_headers,
            sections,
            dirs,
            data,
        })
    }

    /// The image as the loader leaves it before relocation and linking:
    /// `SizeOfImage` bytes, headers then each section at its RVA, the rest zero.
    pub fn layout(&self) -> Vec<u8> {
        let mut image = vec![0u8; self.size_of_image as usize];
        image[..self.size_of_headers as usize]
            .copy_from_slice(&self.data[..self.size_of_headers as usize]);
        for s in &self.sections {
            let n = s.raw_size.min(s.vsize) as usize;
            // A section with no file bytes is zero-filled: its raw offset
            // means nothing and `parse` did not bound it.
            if n == 0 {
                continue;
            }
            let (src, dst) = (s.raw_off as usize, s.rva as usize);
            image[dst..dst + n].copy_from_slice(&self.data[src..src + n]);
        }
        image
    }

    /// `(rva, length, Win32 PAGE_* protection)` for the headers and each
    /// section, page-rounded. Where sections share a page the later one wins,
    /// which only happens in a file that breaks its own section alignment.
    pub fn protections(&self) -> Vec<(u32, u32, u32)> {
        let mut out = vec![(0, self.size_of_headers.div_ceil(PAGE) * PAGE, 0x02)];
        for s in &self.sections {
            let exec = s.chars & 0x2000_0000 != 0;
            let write = s.chars & 0x8000_0000 != 0;
            let protect = match (exec, write) {
                (true, true) => 0x40,
                (true, false) => 0x20,
                (false, true) => 0x04,
                (false, false) => 0x02,
            };
            let start = s.rva & !(PAGE - 1);
            let end = align_up(s.rva + s.vsize, PAGE).unwrap_or(self.size_of_image);
            out.push((start, end.min(self.size_of_image) - start, protect));
        }
        out
    }

    pub fn has_tls(&self) -> bool {
        self.dirs[DIR_TLS].0 != 0
    }

    /// Add `new_base - image_base` to every relocated address in `image`.
    /// With no move there is nothing to do, relocations or not.
    pub fn relocate(&self, image: &mut [u8], new_base: u32) -> Result<()> {
        let delta = new_base.wrapping_sub(self.image_base);
        if delta == 0 {
            return Ok(());
        }
        let (rva, size) = self.dirs[DIR_RELOC];
        if size == 0 {
            bail!(
                "the image is linked to 0x{:x}, that range is taken, and the file has no \
                 relocations to move it",
                self.image_base
            );
        }
        let Some(end) = rva.checked_add(size).filter(|&e| e as usize <= image.len()) else {
            bail!("relocation directory is outside the image");
        };
        let mut at = rva as usize;
        while at + 8 <= end as usize {
            let page = u32_at(image, at)?;
            let block = u32_at(image, at + 4)? as usize;
            if block < 8 || at + block > end as usize {
                bail!("relocation block at RVA 0x{at:x} has size {block}");
            }
            for e in (at + 8..at + block).step_by(2) {
                let entry = u16_at(image, e)?;
                let (kind, offset) = (entry >> 12, entry & 0xFFF);
                match kind {
                    0 => {}
                    3 => {
                        let site = page as usize + offset as usize;
                        let old = u32_at(image, site)?;
                        image[site..site + 4]
                            .copy_from_slice(&old.wrapping_add(delta).to_le_bytes());
                    }
                    other => bail!(
                        "base relocation type {other} at RVA 0x{page:x}+0x{offset:x} is not supported"
                    ),
                }
            }
            at += block;
        }
        Ok(())
    }

    /// Fill the import address table. `resolve(dll, what)` returns the
    /// address the loader would have stored; the table is read from
    /// `OriginalFirstThunk` (names stay intact) and written to `FirstThunk`.
    pub fn link_imports(
        &self,
        image: &mut [u8],
        resolve: &mut dyn FnMut(&str, ImportRef) -> Result<u32>,
    ) -> Result<()> {
        let (rva, _) = self.dirs[DIR_IMPORT];
        if rva == 0 {
            return Ok(());
        }
        for d in 0..MAX_IMPORT_DLLS {
            let desc = rva as usize + d * 20;
            let oft = u32_at(image, desc)?;
            let name_rva = u32_at(image, desc + 12)?;
            let first = u32_at(image, desc + 16)?;
            if name_rva == 0 {
                return Ok(());
            }
            let dll = name_at(image, name_rva, 260)?;
            let names = if oft != 0 { oft } else { first };
            for i in 0..MAX_THUNKS {
                let entry = u32_at(image, names as usize + 4 * i)?;
                if entry == 0 {
                    break;
                }
                let address = if entry & 0x8000_0000 != 0 {
                    resolve(&dll, ImportRef::Ordinal((entry & 0xFFFF) as u16))?
                } else {
                    let name = name_at(image, entry.wrapping_add(2), 256)?;
                    resolve(&dll, ImportRef::Name(&name))?
                };
                let slot = first as usize + 4 * i;
                let Some(dst) = image.get_mut(slot..slot + 4) else {
                    bail!("import slot at RVA 0x{slot:x} is outside the image");
                };
                dst.copy_from_slice(&address.to_le_bytes());
            }
        }
        bail!("import directory lists more than {MAX_IMPORT_DLLS} DLLs")
    }
}

/// Look `which` up in the export table of the PE image mapped at `base`.
/// `read(addr, len)` reads guest memory and fails on an unreadable range.
/// `Ok(None)` means the image has no such export (or no export table).
pub fn find_export(
    read: &mut dyn FnMut(u32, usize) -> Result<Vec<u8>>,
    base: u32,
    which: ImportRef,
) -> Result<Option<Export>> {
    let at = |rva: u32| base.wrapping_add(rva);
    let dos = read(base, 0x40)?;
    let pe = u32_at(&dos, 0x3C)?;
    let nt = read(at(pe), 24 + 96 + 8)?;
    if nt.get(..4) != Some(b"PE\0\0") || u16_at(&nt, 24)? != 0x010B {
        bail!("module at 0x{base:x} is not a PE32 image");
    }
    let (exp_rva, exp_size) = (u32_at(&nt, 24 + 96)?, u32_at(&nt, 24 + 96 + 4)?);
    if exp_rva == 0 || exp_size < 40 {
        return Ok(None);
    }
    let dir = read(at(exp_rva), 40)?;
    let ordinal_base = u32_at(&dir, 16)?;
    let nfuncs = u32_at(&dir, 20)?;
    let nnames = u32_at(&dir, 24)?;
    if nfuncs > MAX_EXPORTS || nnames > MAX_EXPORTS {
        bail!("export table of the module at 0x{base:x} claims {nfuncs} functions, {nnames} names");
    }
    let (funcs, names, ords) = (u32_at(&dir, 28)?, u32_at(&dir, 32)?, u32_at(&dir, 36)?);
    let index = match which {
        ImportRef::Ordinal(o) => u32::from(o).wrapping_sub(ordinal_base),
        ImportRef::Name(want) => {
            if nnames == 0 {
                return Ok(None);
            }
            let name_rvas = read(at(names), 4 * nnames as usize)?;
            let name_ords = read(at(ords), 2 * nnames as usize)?;
            let mut wanted = want.as_bytes().to_vec();
            wanted.push(0);
            let mut found = None;
            for i in 0..nnames as usize {
                let rva = u32_at(&name_rvas, 4 * i)?;
                // One read of exactly the wanted length: a longer or shorter
                // name cannot compare equal, and an unreadable one is no match.
                if read(at(rva), wanted.len()).is_ok_and(|b| b == wanted) {
                    found = Some(u16_at(&name_ords, 2 * i)?);
                    break;
                }
            }
            match found {
                Some(i) => i,
                None => return Ok(None),
            }
        }
    };
    if index >= nfuncs {
        return Ok(None);
    }
    let target = u32_at(&read(at(funcs.wrapping_add(4 * index)), 4)?, 0)?;
    if target == 0 {
        return Ok(None);
    }
    if target >= exp_rva && target - exp_rva < exp_size {
        let mut bytes = Vec::new();
        for i in 0..256u32 {
            let b = read(at(target.wrapping_add(i)), 1)?[0];
            if b == 0 {
                break;
            }
            bytes.push(b);
        }
        return Ok(Some(Export::Forward(
            String::from_utf8_lossy(&bytes).into_owned(),
        )));
    }
    Ok(Some(Export::Address(at(target))))
}

/// Split a forwarder string (`"KERNEL32.HeapAlloc"`, `"NTDLL.#12"`) into the
/// DLL it names (no extension) and what to look up there.
pub fn parse_forwarder(f: &str) -> Option<(&str, ForwardTarget<'_>)> {
    let (dll, what) = f.split_once('.')?;
    let target = match what.strip_prefix('#') {
        Some(n) => ForwardTarget::Ordinal(n.parse().ok()?),
        None => ForwardTarget::Name(what),
    };
    Some((dll, target))
}

/// The right-hand side of a forwarder string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardTarget<'a> {
    Name(&'a str),
    Ordinal(u16),
}

impl<'a> From<ForwardTarget<'a>> for ImportRef<'a> {
    fn from(t: ForwardTarget<'a>) -> Self {
        match t {
            ForwardTarget::Name(n) => ImportRef::Name(n),
            ForwardTarget::Ordinal(o) => ImportRef::Ordinal(o),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `fixtures/winsnap_plug.dll`, built from `fixtures/src/winsnap_plug.c`.
    /// The numbers below are from `objdump -p` on that file, not from this
    /// module: 0x7000-byte image linked to 0x1000_0000, `Filter` (ordinal 1)
    /// at RVA 0x1067 and `Second` (ordinal 2) at 0x10e6, an entry point at
    /// 0x10ee, eight `HIGHLOW` sites, and an import address table at 0x5050:
    /// `GetProcessHeap`, `HeapAlloc` (KERNEL32.dll), then `Mix`
    /// (winsnap_rt.dll).
    fn plug() -> Vec<u8> {
        std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/winsnap_plug.dll"
        ))
        .expect("the fixture is checked in")
    }

    const SITES: [usize; 8] = [
        0x108c, 0x109d, 0x10bb, 0x10d4, 0x10ff, 0x1112, 0x2000, 0x2004,
    ];

    /// File offset of data directory `n`'s `(rva, size)`.
    fn dir_at(file: &[u8], n: usize) -> usize {
        let pe = u32_at(file, 0x3C).unwrap() as usize;
        pe + 24 + 96 + 8 * n
    }

    fn u32_of(image: &[u8], at: usize) -> u32 {
        u32_at(image, at).unwrap()
    }

    #[test]
    fn parses_the_fixture_the_way_the_linker_describes_it() {
        let pe = PeImage::parse(plug()).unwrap();
        assert_eq!(pe.image_base, 0x1000_0000);
        assert_eq!(pe.size_of_image, 0x7000);
        assert_eq!(pe.entry_rva, 0x10EE);
        assert!(pe.is_dll);
        assert!(!pe.has_tls());
        let image = pe.layout();
        assert_eq!(image.len(), 0x7000);
        assert_eq!(&image[..2], b"MZ", "headers are at RVA 0");
        // `.text` starts at RVA 0x1000, from file offset 0x400.
        assert_eq!(image[0x1000..0x1010], plug()[0x400..0x410]);
        // `.bss` (RVA 0x3000, no raw bytes) is zero.
        assert!(image[0x3000..0x3004].iter().all(|&b| b == 0));
    }

    #[test]
    fn protections_follow_the_section_flags() {
        let pe = PeImage::parse(plug()).unwrap();
        let p = pe.protections();
        assert_eq!(p[0], (0, 0x1000, 0x02), "headers are read-only");
        assert!(
            p.contains(&(0x1000, 0x1000, 0x20)),
            ".text is execute-read: {p:x?}"
        );
        assert!(
            p.contains(&(0x3000, 0x1000, 0x04)),
            ".bss is read-write: {p:x?}"
        );
        assert!(
            p.contains(&(0x5000, 0x1000, 0x02)),
            ".idata is read-only: {p:x?}"
        );
    }

    #[test]
    fn relocation_changes_exactly_the_highlow_sites_by_the_move() {
        let pe = PeImage::parse(plug()).unwrap();
        let before = pe.layout();
        let mut after = before.clone();
        pe.relocate(&mut after, 0x5000_0000).unwrap();
        let delta = 0x4000_0000u32;
        let changed: Vec<usize> = (0..before.len() - 3)
            .filter(|&i| before[i..i + 4] != after[i..i + 4])
            .collect();
        // Overlapping 4-byte windows around a changed site also differ, so
        // compare sites, not windows.
        for s in SITES {
            assert_eq!(
                u32_of(&after, s),
                u32_of(&before, s).wrapping_add(delta),
                "site 0x{s:x}"
            );
            assert!(changed.contains(&s));
        }
        assert!(
            changed
                .iter()
                .all(|&i| SITES.iter().any(|&s| i + 3 >= s && i <= s + 3)),
            "something other than a HIGHLOW site changed: {changed:x?}"
        );
        // Not moved: nothing to do, whether or not the file has relocations.
        let mut same = before.clone();
        pe.relocate(&mut same, 0x1000_0000).unwrap();
        assert_eq!(same, before);
    }

    #[test]
    fn an_image_that_must_move_and_cannot_is_refused() {
        let mut file = plug();
        let at = dir_at(&file, DIR_RELOC);
        file[at..at + 8].fill(0);
        let pe = PeImage::parse(file).unwrap();
        let mut image = pe.layout();
        assert!(pe.relocate(&mut image, 0x1000_0000).is_ok());
        let err = pe.relocate(&mut image, 0x5000_0000).unwrap_err();
        assert!(err.to_string().contains("no relocations"), "{err}");

        // A relocation type this loader does not know is not skipped.
        let pe = PeImage::parse(plug()).unwrap();
        let mut image = pe.layout();
        let entry = 0x6008; // first entry of the first block
        image[entry + 1] = (image[entry + 1] & 0x0F) | 0xA0; // type 10 (DIR64)
        let err = pe.relocate(&mut image, 0x5000_0000).unwrap_err();
        assert!(err.to_string().contains("type 10"), "{err}");
    }

    #[test]
    fn links_every_import_through_the_resolver() {
        let pe = PeImage::parse(plug()).unwrap();
        let mut image = pe.layout();
        let mut asked = Vec::new();
        pe.link_imports(&mut image, &mut |dll, what| {
            asked.push((dll.to_string(), what.stub_name()));
            Ok(0xA000_0000 + asked.len() as u32)
        })
        .unwrap();
        assert_eq!(
            asked,
            [
                ("KERNEL32.dll", "GetProcessHeap"),
                ("KERNEL32.dll", "HeapAlloc"),
                ("winsnap_rt.dll", "Mix"),
            ]
            .map(|(d, n)| (d.to_string(), n.to_string()))
        );
        assert_eq!(u32_of(&image, 0x5050), 0xA000_0001);
        assert_eq!(u32_of(&image, 0x5054), 0xA000_0002);
        assert_eq!(u32_of(&image, 0x505C), 0xA000_0003);
        // The names table is untouched, so a second link sees the same imports.
        let mut again = Vec::new();
        pe.link_imports(&mut image, &mut |_, w| {
            again.push(w.stub_name());
            Ok(0)
        })
        .unwrap();
        assert_eq!(again, ["GetProcessHeap", "HeapAlloc", "Mix"]);
        // A resolver that fails fails the link.
        let mut image = pe.layout();
        let err = pe
            .link_imports(&mut image, &mut |_, _| bail!("nope"))
            .unwrap_err();
        assert_eq!(err.to_string(), "nope");
    }

    fn reader(image: &[u8], base: u32) -> impl FnMut(u32, usize) -> Result<Vec<u8>> + '_ {
        move |addr, n| {
            let at = addr.wrapping_sub(base) as usize;
            image
                .get(at..at + n)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| anyhow::anyhow!("unreadable 0x{addr:x}"))
        }
    }

    #[test]
    fn finds_exports_by_name_and_by_ordinal_and_nothing_else() {
        let pe = PeImage::parse(plug()).unwrap();
        let image = pe.layout();
        let base = 0x5000_0000;
        let mut r = reader(&image, base);
        let at = |rva: u32| Some(Export::Address(base + rva));
        assert_eq!(
            find_export(&mut r, base, ImportRef::Name("Filter")).unwrap(),
            at(0x1067)
        );
        assert_eq!(
            find_export(&mut r, base, ImportRef::Name("Second")).unwrap(),
            at(0x10E6)
        );
        assert_eq!(
            find_export(&mut r, base, ImportRef::Ordinal(1)).unwrap(),
            at(0x1067)
        );
        assert_eq!(
            find_export(&mut r, base, ImportRef::Ordinal(2)).unwrap(),
            at(0x10E6)
        );
        for miss in ["filter", "Filte", "FilterX", "", "NoSuchExport"] {
            assert_eq!(
                find_export(&mut r, base, ImportRef::Name(miss)).unwrap(),
                None,
                "{miss:?}"
            );
        }
        for miss in [0u16, 3, 0xFFFF] {
            assert_eq!(
                find_export(&mut r, base, ImportRef::Ordinal(miss)).unwrap(),
                None,
                "ordinal {miss}"
            );
        }
    }

    #[test]
    fn an_export_that_points_into_the_export_table_is_a_forwarder() {
        let pe = PeImage::parse(plug()).unwrap();
        let mut image = pe.layout();
        // Make the table claim a page of room, put a forwarder string in it
        // and point `Filter` there.
        let size_at = dir_at(&plug(), 0) + 4;
        image[size_at..size_at + 4].copy_from_slice(&0x1000u32.to_le_bytes());
        image[0x4100..0x410B].copy_from_slice(b"OTHER.Func\0");
        image[0x4028..0x402C].copy_from_slice(&0x4100u32.to_le_bytes());
        let mut r = reader(&image, 0x5000_0000);
        let f = find_export(&mut r, 0x5000_0000, ImportRef::Name("Filter")).unwrap();
        assert_eq!(f, Some(Export::Forward("OTHER.Func".into())));
        assert_eq!(
            parse_forwarder("OTHER.Func"),
            Some(("OTHER", ForwardTarget::Name("Func")))
        );
        assert_eq!(
            parse_forwarder("NTDLL.#12"),
            Some(("NTDLL", ForwardTarget::Ordinal(12)))
        );
        assert_eq!(parse_forwarder("nodot"), None);
        assert_eq!(parse_forwarder("A.#x"), None);
    }

    #[test]
    fn a_module_without_exports_has_none_and_a_non_pe_is_an_error() {
        let host = PeImage::parse(
            std::fs::read(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/fixtures/winsnap_host.exe"
            ))
            .unwrap(),
        )
        .unwrap();
        let image = host.layout();
        let mut r = reader(&image, 0x40_0000);
        assert_eq!(
            find_export(&mut r, 0x40_0000, ImportRef::Name("parse")).unwrap(),
            None
        );
        let junk = vec![0x41u8; 0x1000];
        let mut r = reader(&junk, 0x40_0000);
        assert!(find_export(&mut r, 0x40_0000, ImportRef::Name("x")).is_err());
    }

    #[test]
    fn a_file_that_is_not_a_loadable_pe32_is_refused_with_the_reason() {
        let good = plug();
        let reject = |bytes: Vec<u8>, why: &str| {
            let e = PeImage::parse(bytes).expect_err(why).to_string();
            assert!(e.contains(why), "expected {why:?} in {e:?}");
        };
        reject(Vec::new(), "no MZ");
        reject(vec![b'M', b'Z'], "cut short");
        reject(good[..0x180].to_vec(), "extend past the file");
        let pe = u32_at(&good, 0x3C).unwrap() as usize;
        let mut bad = good.clone();
        bad[pe] = b'X';
        reject(bad, "no PE signature");
        let mut bad = good.clone();
        bad[pe + 24..pe + 26].copy_from_slice(&0x020Bu16.to_le_bytes());
        reject(bad, "PE32+");
        let mut bad = good.clone();
        bad[pe + 4..pe + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        reject(bad, "not x86");
        // Raw data that runs past the end of the file.
        reject(good[..good.len() - 0x100].to_vec(), "extends past the file");
        // SizeOfImage that is not page-aligned, and one that is absurd.
        let mut bad = good.clone();
        bad[pe + 24 + 56..pe + 24 + 60].copy_from_slice(&0x7001u32.to_le_bytes());
        reject(bad, "SizeOfImage");
        let mut bad = good;
        bad[pe + 24 + 56..pe + 24 + 60].copy_from_slice(&0xFFFF_F000u32.to_le_bytes());
        reject(bad, "SizeOfImage");
    }

    /// File offset of section `n`'s 40-byte header.
    fn section_at(file: &[u8], n: usize) -> usize {
        let pe = u32_at(file, 0x3C).unwrap() as usize;
        let opt_size = u16_at(file, pe + 20).unwrap() as usize;
        pe + 24 + opt_size + 40 * n
    }

    #[test]
    fn a_section_without_file_bytes_is_zero_whatever_its_raw_offset_says() {
        // `.bss` has no raw bytes; give it a raw offset far past the file.
        // The loader zero-fills such a section and never reads the offset.
        let mut file = plug();
        let bss = (0..8)
            .map(|n| section_at(&file, n))
            .find(|&at| file[at..at + 4] == *b".bss")
            .expect("the fixture has a .bss");
        assert_eq!(u32_of(&file, bss + 16), 0, ".bss has no raw bytes");
        file[bss + 20..bss + 24].copy_from_slice(&0x0FFF_0000u32.to_le_bytes());
        let pe = PeImage::parse(file).unwrap();
        let image = pe.layout();
        assert_eq!(image.len(), 0x7000);
        assert!(image[0x3000..0x4000].iter().all(|&b| b == 0));
        // The sections are laid out as before (the headers hold the patch).
        assert_eq!(
            image[0x1000..],
            PeImage::parse(plug()).unwrap().layout()[0x1000..]
        );
    }

    #[test]
    fn an_export_table_near_the_top_of_the_address_space_is_no_panic() {
        // `AddressOfFunctions` at RVA 0xFFFF_FFFF: the slot of the second
        // export, RVA + 4, wraps the 32-bit space. Addresses wrap as the
        // loader's 32-bit pointer arithmetic does (the slot lands at the
        // image's byte 3), and the answer is whatever that slot holds, not
        // the real export and not an overflow panic.
        let pe = PeImage::parse(plug()).unwrap();
        let mut image = pe.layout();
        let exp = u32_of(&image, dir_at(&image, 0)) as usize;
        image[exp + 28..exp + 32].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let mut r = reader(&image, 0x1000_0000);
        let garbage = 0x1000_0000 + u32_of(&image, 3);
        for which in [ImportRef::Ordinal(2), ImportRef::Name("Second")] {
            let got = find_export(&mut r, 0x1000_0000, which).unwrap();
            assert!(
                matches!(got, Some(Export::Address(a)) if a == garbage),
                "{got:?}"
            );
        }
    }

    #[test]
    fn a_tls_directory_is_reported_so_the_loader_can_refuse_it() {
        let mut file = plug();
        let at = dir_at(&file, DIR_TLS);
        file[at..at + 4].copy_from_slice(&0x2000u32.to_le_bytes());
        assert!(PeImage::parse(file).unwrap().has_tls());
    }
}
