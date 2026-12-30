//! ELF64 little-endian relocatable object writer.

use std::collections::BTreeMap;

use super::asm::Reloc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Section {
    Text,
    Data,
    Bss,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SymbolKind {
    /// A label inside `.text`, not visible to the linker's users.
    Local,
    Function,
    Object,
}

#[derive(Debug, Clone)]
pub(super) struct Symbol {
    name: String,
    section: Section,
    value: u64,
    size: u64,
    kind: SymbolKind,
}

impl Symbol {
    pub fn function(name: &str, value: u64, size: u64) -> Symbol {
        Symbol {
            name: name.to_string(),
            section: Section::Text,
            value,
            size,
            kind: SymbolKind::Function,
        }
    }

    pub fn object(name: &str, section: Section, value: u64, size: u64) -> Symbol {
        Symbol {
            name: name.to_string(),
            section,
            value,
            size,
            kind: SymbolKind::Object,
        }
    }

    pub fn local(name: &str, value: u64) -> Symbol {
        Symbol {
            name: name.to_string(),
            section: Section::Text,
            value,
            size: 0,
            kind: SymbolKind::Local,
        }
    }
}

#[derive(Debug)]
pub(super) struct Object {
    machine: u16,
    flags: u32,
    pub text: Vec<u8>,
    pub text_relocs: Vec<Reloc>,
    pub data: Vec<u8>,
    pub data_relocs: Vec<Reloc>,
    pub data_align: u64,
    pub bss_size: u64,
    pub symbols: Vec<Symbol>,
}

const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;
const SHF_INFO_LINK: u64 = 0x40;

/// Section header indices, in the order they are written.
const TEXT: u16 = 1;
const DATA: u16 = 2;
const BSS: u16 = 3;
const SYMTAB: u32 = 6;
const STRTAB: u32 = 7;
const SHSTRTAB: u16 = 9;
const SECTION_COUNT: u16 = 10;

struct Header {
    name: &'static str,
    kind: u32,
    flags: u64,
    body: Vec<u8>,
    /// Size of a `NOBITS` section, which has no body.
    nobits: u64,
    link: u32,
    info: u32,
    align: u64,
    entry: u64,
}

impl Header {
    fn new(name: &'static str, kind: u32, flags: u64, body: Vec<u8>, align: u64) -> Header {
        Header {
            name,
            kind,
            flags,
            body,
            nobits: 0,
            link: 0,
            info: 0,
            align,
            entry: 0,
        }
    }

    fn rela(name: &'static str, target: u16, body: Vec<u8>) -> Header {
        Header {
            link: SYMTAB,
            info: u32::from(target),
            entry: 24,
            ..Header::new(name, SHT_RELA, SHF_INFO_LINK, body, 8)
        }
    }
}

/// A NUL-separated string table that starts with the empty string.
struct Strings(Vec<u8>);

impl Strings {
    fn add(&mut self, text: &str) -> u32 {
        let offset = self.0.len() as u32;
        self.0.extend_from_slice(text.as_bytes());
        self.0.push(0);
        offset
    }
}

impl Object {
    pub fn new(machine: u16, flags: u32) -> Object {
        Object {
            machine,
            flags,
            text: Vec::new(),
            text_relocs: Vec::new(),
            data: Vec::new(),
            data_relocs: Vec::new(),
            data_align: 1,
            bss_size: 0,
            symbols: Vec::new(),
        }
    }

    pub fn write(&self) -> Vec<u8> {
        let mut strings = Strings(vec![0]);
        let mut table = vec![0u8; 24];
        let mut indices: BTreeMap<&str, u64> = BTreeMap::new();
        let mut entry =
            |table: &mut Vec<u8>, name: &str, info: u8, shndx: u16, value: u64, size| {
                table.extend_from_slice(&strings.add(name).to_le_bytes());
                table.extend_from_slice(&[info, 0]);
                table.extend_from_slice(&shndx.to_le_bytes());
                table.extend_from_slice(&value.to_le_bytes());
                table.extend_from_slice(&u64::to_le_bytes(size));
            };

        // Local symbols come first, then every global one.
        let (locals, globals): (Vec<&Symbol>, Vec<&Symbol>) = self
            .symbols
            .iter()
            .partition(|s| s.kind == SymbolKind::Local);
        let first_global = 1 + locals.len();
        for symbol in locals.iter().chain(&globals) {
            let shndx = match symbol.section {
                Section::Text => TEXT,
                Section::Data => DATA,
                Section::Bss => BSS,
            };
            let info = match symbol.kind {
                SymbolKind::Local => 0x00,
                SymbolKind::Object => 0x11,
                SymbolKind::Function => 0x12,
            };
            indices.insert(&symbol.name, (table.len() / 24) as u64);
            entry(
                &mut table,
                &symbol.name,
                info,
                shndx,
                symbol.value,
                symbol.size,
            );
        }
        // Anything referenced but not defined here is left to the linker.
        for reloc in self.text_relocs.iter().chain(&self.data_relocs) {
            if !indices.contains_key(reloc.symbol.as_str()) {
                indices.insert(&reloc.symbol, (table.len() / 24) as u64);
                entry(&mut table, &reloc.symbol, 0x10, 0, 0, 0);
            }
        }

        let relocations = |relocs: &[Reloc]| {
            let mut body = Vec::with_capacity(24 * relocs.len());
            for reloc in relocs {
                let info = (indices[reloc.symbol.as_str()] << 32) | u64::from(reloc.kind);
                body.extend_from_slice(&reloc.offset.to_le_bytes());
                body.extend_from_slice(&info.to_le_bytes());
                body.extend_from_slice(&0i64.to_le_bytes());
            }
            body
        };

        let mut names = Strings(vec![0]);
        let headers = [
            Header::new(
                ".text",
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
                self.text.clone(),
                4,
            ),
            Header::new(
                ".data",
                SHT_PROGBITS,
                SHF_ALLOC | SHF_WRITE,
                self.data.clone(),
                self.data_align.max(8),
            ),
            Header {
                nobits: self.bss_size,
                ..Header::new(
                    ".bss",
                    SHT_NOBITS,
                    SHF_ALLOC | SHF_WRITE,
                    Vec::new(),
                    self.data_align.max(8),
                )
            },
            Header::rela(".rela.text", TEXT, relocations(&self.text_relocs)),
            Header::rela(".rela.data", DATA, relocations(&self.data_relocs)),
            Header {
                link: STRTAB,
                info: first_global as u32,
                entry: 24,
                ..Header::new(".symtab", SHT_SYMTAB, 0, table, 8)
            },
            Header::new(".strtab", SHT_STRTAB, 0, strings.0, 1),
            // An empty note marks the stack as non-executable.
            Header::new(".note.GNU-stack", SHT_PROGBITS, 0, Vec::new(), 1),
        ];
        let mut name_offsets: Vec<u32> = headers.iter().map(|h| names.add(h.name)).collect();
        name_offsets.push(names.add(".shstrtab"));
        let shstrtab = Header::new(".shstrtab", SHT_STRTAB, 0, names.0, 1);

        let mut out = vec![0u8; 64];
        let mut section_headers = vec![0u8; 64];
        for (header, name) in headers.iter().chain([&shstrtab]).zip(name_offsets) {
            out.resize(
                (out.len() as u64).next_multiple_of(header.align) as usize,
                0,
            );
            let size = if header.kind == SHT_NOBITS {
                header.nobits
            } else {
                header.body.len() as u64
            };
            section_headers.extend_from_slice(&name.to_le_bytes());
            section_headers.extend_from_slice(&header.kind.to_le_bytes());
            for field in [header.flags, 0, out.len() as u64, size] {
                section_headers.extend_from_slice(&field.to_le_bytes());
            }
            section_headers.extend_from_slice(&header.link.to_le_bytes());
            section_headers.extend_from_slice(&header.info.to_le_bytes());
            section_headers.extend_from_slice(&header.align.to_le_bytes());
            section_headers.extend_from_slice(&header.entry.to_le_bytes());
            out.extend_from_slice(&header.body);
        }
        out.resize((out.len() as u64).next_multiple_of(8) as usize, 0);
        let table_offset = out.len() as u64;
        out.extend_from_slice(&section_headers);

        let mut file_header = Vec::with_capacity(64);
        file_header.extend_from_slice(b"\x7fELF\x02\x01\x01");
        file_header.resize(16, 0);
        file_header.extend_from_slice(&1u16.to_le_bytes()); // ET_REL
        file_header.extend_from_slice(&self.machine.to_le_bytes());
        file_header.extend_from_slice(&1u32.to_le_bytes());
        for field in [0u64, 0, table_offset] {
            file_header.extend_from_slice(&field.to_le_bytes());
        }
        file_header.extend_from_slice(&self.flags.to_le_bytes());
        for field in [64u16, 0, 0, 64, SECTION_COUNT, SHSTRTAB] {
            file_header.extend_from_slice(&field.to_le_bytes());
        }
        out[..64].copy_from_slice(&file_header);
        out
    }
}
