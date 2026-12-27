//! Test-only ELF64 loading and execution in Fission's emulator: a flat linker
//! for the relocatable objects under test (so no external tool is needed) and
//! a loader for executables that `ld.lld` produced.

use std::collections::BTreeMap;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const TEXT_BASE: u64 = 0x1_0000;
const STOP_PAGE: u64 = 0xF000;
const STACK_BASE: u64 = 0x100_0000;
const STACK_SIZE: u64 = 0x40_0000;
const PAGE: u64 = 0x1_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isa {
    Riscv64,
    Aarch64,
}

impl Isa {
    pub const ALL: [Isa; 2] = [Isa::Riscv64, Isa::Aarch64];

    pub fn target(self) -> &'static str {
        match self {
            Isa::Riscv64 => "riscv64",
            Isa::Aarch64 => "aarch64",
        }
    }

    fn language(self) -> &'static str {
        match self {
            Isa::Riscv64 => "RISCV:LE:64:default",
            Isa::Aarch64 => "AARCH64:LE:64:v8A",
        }
    }

    fn arg_register(self, index: usize) -> String {
        match self {
            Isa::Riscv64 => format!("a{index}"),
            Isa::Aarch64 => format!("x{index}"),
        }
    }

    fn link_register(self) -> &'static str {
        match self {
            Isa::Riscv64 => "ra",
            Isa::Aarch64 => "x30",
        }
    }

    /// A branch to itself.
    fn stop_instruction(self) -> u32 {
        match self {
            Isa::Riscv64 => 0x0000_006F,
            Isa::Aarch64 => 0x1400_0000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Segment {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub executable: bool,
}

#[derive(Debug, Clone)]
pub struct Image {
    pub segments: Vec<Segment>,
    pub symbols: BTreeMap<String, u64>,
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

pub fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn name_at(table: &[u8], offset: usize) -> String {
    let end = table[offset..].iter().position(|&b| b == 0).unwrap();
    String::from_utf8(table[offset..offset + end].to_vec()).unwrap()
}

struct SectionHeader {
    name: String,
    kind: u32,
    flags: u64,
    offset: usize,
    size: usize,
    link: u32,
    info: u32,
    align: u64,
}

const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_NOBITS: u32 = 8;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;

fn section_headers(elf: &[u8]) -> Vec<SectionHeader> {
    assert_eq!(&elf[..6], b"\x7fELF\x02\x01", "little-endian ELF64");
    let table = u64_at(elf, 40) as usize;
    let count = usize::from(u16_at(elf, 60));
    let names = table + usize::from(u16_at(elf, 62)) * 64;
    let names = &elf[u64_at(elf, names + 24) as usize..];
    (0..count)
        .map(|i| {
            let h = table + i * 64;
            SectionHeader {
                name: name_at(names, u32_at(elf, h) as usize),
                kind: u32_at(elf, h + 4),
                flags: u64_at(elf, h + 8),
                offset: u64_at(elf, h + 24) as usize,
                size: u64_at(elf, h + 32) as usize,
                link: u32_at(elf, h + 40),
                info: u32_at(elf, h + 44),
                align: u64_at(elf, h + 48),
            }
        })
        .collect()
}

struct Symbol {
    name: String,
    section: usize,
    value: u64,
}

fn symbol_table(elf: &[u8], sections: &[SectionHeader]) -> Vec<Symbol> {
    let table = sections
        .iter()
        .find(|s| s.kind == SHT_SYMTAB)
        .expect("symbol table");
    let names = &elf[sections[table.link as usize].offset..];
    (0..table.size / 24)
        .map(|i| {
            let s = table.offset + i * 24;
            Symbol {
                name: name_at(names, u32_at(elf, s) as usize),
                section: usize::from(u16_at(elf, s + 6)),
                value: u64_at(elf, s + 8),
            }
        })
        .collect()
}

struct Rela {
    target: usize,
    offset: u64,
    kind: u32,
    symbol: usize,
    addend: i64,
}

impl Image {
    pub fn link_object(elf: &[u8]) -> Image {
        assert_eq!(u16_at(elf, 16), 1, "relocatable object");
        let sections = section_headers(elf);
        let mut cursor = TEXT_BASE;
        let mut segments = Vec::new();
        let mut placed: BTreeMap<usize, (usize, u64)> = BTreeMap::new();
        let allocated = sections
            .iter()
            .enumerate()
            .filter(|(_, s)| s.flags & SHF_ALLOC != 0 && s.size > 0);
        for (index, section) in allocated {
            cursor = cursor.next_multiple_of(PAGE.max(section.align));
            let bytes = if section.kind == SHT_NOBITS {
                vec![0; section.size]
            } else {
                elf[section.offset..section.offset + section.size].to_vec()
            };
            placed.insert(index, (segments.len(), cursor));
            segments.push(Segment {
                address: cursor,
                bytes,
                executable: section.flags & SHF_EXECINSTR != 0,
            });
            cursor += section.size as u64;
        }

        let symbols = symbol_table(elf, &sections);
        let address = |symbol: &Symbol| {
            let (_, base) = placed
                .get(&symbol.section)
                .unwrap_or_else(|| panic!("undefined symbol `{}`", symbol.name));
            base + symbol.value
        };

        let relas: Vec<Rela> = sections
            .iter()
            .filter(|s| s.kind == SHT_RELA)
            .flat_map(|s| {
                (0..s.size / 24).map(move |i| {
                    let r = s.offset + i * 24;
                    let info = u64_at(elf, r + 8);
                    Rela {
                        target: s.info as usize,
                        offset: u64_at(elf, r),
                        kind: info as u32,
                        symbol: (info >> 32) as usize,
                        addend: u64_at(elf, r + 16) as i64,
                    }
                })
            })
            .collect();

        let is_riscv = u16_at(elf, 18) == 243;
        for rela in &relas {
            let (segment, base) = placed[&rela.target];
            let at = rela.offset as usize;
            let place = base + rela.offset;
            let value = address(&symbols[rela.symbol]).wrapping_add(rela.addend as u64);
            let data = &mut segments[segment].bytes;
            let relative = value.wrapping_sub(place) as i64;
            if is_riscv {
                match rela.kind {
                    2 => data[at..at + 8].copy_from_slice(&value.to_le_bytes()),
                    19 => {
                        let high = (relative + 0x800) >> 12;
                        patch(data, at, 0xFFFF_F000, (high as u32) << 12);
                        let low = relative - (high << 12);
                        patch(data, at + 4, 0xFFF0_0000, (low as u32) << 20);
                    }
                    23 => {
                        let high = (relative + 0x800) >> 12;
                        patch(data, at, 0xFFFF_F000, (high as u32) << 12);
                    }
                    24 => {
                        // The symbol labels the `auipc` that carries the HI20.
                        let label = value;
                        let hi = relas
                            .iter()
                            .find(|h| h.kind == 23 && base + h.offset == label)
                            .expect("matching PCREL_HI20");
                        let distance = address(&symbols[hi.symbol])
                            .wrapping_add(hi.addend as u64)
                            .wrapping_sub(label) as i64;
                        let low = distance - (((distance + 0x800) >> 12) << 12);
                        patch(data, at, 0xFFF0_0000, (low as u32) << 20);
                    }
                    other => panic!("unexpected RISC-V relocation {other}"),
                }
            } else {
                match rela.kind {
                    257 => data[at..at + 8].copy_from_slice(&value.to_le_bytes()),
                    275 => {
                        let pages = ((value & !0xFFF) as i64 - (place & !0xFFF) as i64) >> 12;
                        let low = (pages as u32 & 3) << 29;
                        let high = ((pages >> 2) as u32 & 0x7_FFFF) << 5;
                        patch(data, at, 0x60FF_FFE0, low | high);
                    }
                    277 => patch(data, at, 0x003F_FC00, (value as u32 & 0xFFF) << 10),
                    283 => patch(data, at, 0x03FF_FFFF, (relative >> 2) as u32 & 0x03FF_FFFF),
                    other => panic!("unexpected AArch64 relocation {other}"),
                }
            }
        }

        let symbols = symbols
            .iter()
            .filter(|s| !s.name.is_empty() && placed.contains_key(&s.section))
            .map(|s| (s.name.clone(), address(s)))
            .collect();
        Image { segments, symbols }
    }

    pub fn load_executable(elf: &[u8]) -> Image {
        assert_eq!(u16_at(elf, 16), 2, "executable");
        let table = u64_at(elf, 32) as usize;
        let segments = (0..usize::from(u16_at(elf, 56)))
            .map(|i| table + i * 56)
            .filter(|&h| u32_at(elf, h) == 1)
            .map(|h| {
                let offset = u64_at(elf, h + 8) as usize;
                let file = u64_at(elf, h + 32) as usize;
                let mut bytes = elf[offset..offset + file].to_vec();
                bytes.resize(u64_at(elf, h + 40) as usize, 0);
                Segment {
                    address: u64_at(elf, h + 16),
                    bytes,
                    executable: u32_at(elf, h + 4) & 1 != 0,
                }
            })
            .collect();
        let sections = section_headers(elf);
        let symbols = symbol_table(elf, &sections)
            .into_iter()
            .filter(|s| !s.name.is_empty())
            .map(|s| (s.name, s.value))
            .collect();
        Image { segments, symbols }
    }

    /// Bytes of the object's `.text` section.
    pub fn text_of_object(elf: &[u8]) -> Vec<u8> {
        let text = section_headers(elf)
            .into_iter()
            .find(|s| s.name == ".text")
            .expect(".text");
        elf[text.offset..text.offset + text.size].to_vec()
    }
}

fn patch(data: &mut [u8], at: usize, mask: u32, bits: u32) {
    let word = (u32_at(data, at) & !mask) | (bits & mask);
    data[at..at + 4].copy_from_slice(&word.to_le_bytes());
}

/// Why a call did not return.
#[derive(Debug)]
pub struct Stopped {
    pub instruction: u32,
    pub detail: String,
}

pub struct Machine {
    isa: Isa,
    image: Image,
    emulator: Emulator,
}

impl Machine {
    pub fn new(isa: Isa, image: Image) -> Machine {
        let language = isa.language();
        let stop = isa.stop_instruction().to_le_bytes();
        let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(stop.to_vec()))
            .format("raw")
            .is_64bit(true)
            .image_base(STOP_PAGE)
            .entry_point(STOP_PAGE)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: STOP_PAGE,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: stop.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec(language)
            .build()
            .expect("raw binary");
        let load_spec = binary.load_spec().expect("load spec").clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .expect("frontends")
            .into_iter()
            .next()
            .expect("a frontend");
        let arch = ArchInfo::from_language_id(language, Some(&binary)).expect("arch");
        let mut emulator = Emulator::new(
            MachineState::new(),
            binary,
            sleigh,
            arch,
            Box::new(BareMetalEnv::new()),
        )
        .expect("emulator")
        .with_max_inst(Some(200_000_000));
        let ram = emulator.state.ram_space();
        let pages = &mut emulator.state.page_map;
        pages.map_region(STOP_PAGE, 0x1000, prot::RWX, true);
        pages.map_region(STACK_BASE, STACK_SIZE, prot::RW, true);
        for segment in &image.segments {
            let start = segment.address & !0xFFF;
            let end = segment.address + segment.bytes.len() as u64;
            let access = if segment.executable {
                prot::RWX
            } else {
                prot::RW
            };
            pages.map_region(start, (end - start).next_multiple_of(0x1000), access, true);
        }
        emulator.state.write_space(ram, STOP_PAGE, &stop).unwrap();
        for segment in &image.segments {
            emulator
                .state
                .write_space(ram, segment.address, &segment.bytes)
                .unwrap();
        }
        Machine {
            isa,
            image,
            emulator,
        }
    }

    /// Call `function` with its globals reset, returning the raw value of the
    /// return register.
    pub fn call(&mut self, function: &str, args: &[i64]) -> Result<u64, Stopped> {
        let ram = self.emulator.state.ram_space();
        for segment in self.image.segments.iter().filter(|s| !s.executable) {
            self.emulator
                .state
                .write_space(ram, segment.address, &segment.bytes)
                .unwrap();
        }
        let sp = STACK_BASE + STACK_SIZE - 0x1000;
        for (index, &value) in args.iter().enumerate() {
            if index < 8 {
                let register = self.isa.arg_register(index);
                self.emulator
                    .write_register_u64(&register, value as u64)
                    .unwrap();
            } else {
                let slot = sp + 8 * (index as u64 - 8);
                self.emulator
                    .state
                    .write_space(ram, slot, &value.to_le_bytes())
                    .unwrap();
            }
        }
        self.emulator.write_register_u64("sp", sp).unwrap();
        self.emulator
            .write_register_u64(self.isa.link_register(), STOP_PAGE)
            .unwrap();
        self.emulator.pc = *self
            .image
            .symbols
            .get(function)
            .unwrap_or_else(|| panic!("no symbol `{function}`"));
        let outcome = self.emulator.run_until_pc(STOP_PAGE);
        if self.emulator.pc == STOP_PAGE && outcome.is_ok() {
            let register = self.isa.arg_register(0);
            return Ok(self.emulator.read_register_u64(&register).unwrap());
        }
        let pc = self.emulator.pc;
        let instruction = self
            .image
            .segments
            .iter()
            .find(|s| s.executable && (s.address..s.address + s.bytes.len() as u64).contains(&pc))
            .map_or(0, |s| u32_at(&s.bytes, (pc - s.address) as usize));
        Err(Stopped {
            instruction,
            detail: format!("pc {pc:#x}: {outcome:?}"),
        })
    }
}
