//! Emulated unpacking of a synthetic PE32 built in code.
//!
//! The "stub" exercises every way an import slot can end up: left as the
//! loader wrote it, copied, resolved at run time, or reused for data. It then
//! writes code into an empty section and jumps there.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::WindowsEnv;
use fission_emulator::os::windows::loader::load_pe;
use fission_emulator::unpack::EmulatedUnpackResult;
use fission_emulator::{UnpackLimits, emulate_unpack};
use fission_loader::loader::LoadedBinary;
use fission_loader::loader::packers::derived_from_emulated;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use std::time::{Duration, Instant};

const BASE: u32 = 0x0040_0000;
/// The stub's section (code, import tables, strings).
const STUB: u32 = BASE + 0x1000;
/// An empty section the stub fills and jumps to.
const ORIG: u32 = BASE + 0x2000;

const IMPORTS: [&str; 6] = [
    "ExitProcess",
    "Sleep",
    "GetTickCount",
    "CreateFileA",
    "GetModuleHandleA",
    "GetProcAddress",
];

/// Offsets inside the stub section.
const DESCRIPTORS: u32 = 0x400;
const ILT: u32 = 0x440;
const IAT: u32 = 0x480;
const HINTS: u32 = 0x4C0;
const STRINGS: u32 = 0x600;

fn iat(index: u32) -> u32 {
    STUB + IAT + index * 4
}

const COPY_SLOT: u32 = ORIG + 0x100;
const STALE_SLOT: u32 = ORIG + 0x104;
const PROC_SLOT: u32 = ORIG + 0x108;
const HANDLE_SLOT: u32 = ORIG + 0x10C;

fn put(buf: &mut [u8], at: usize, bytes: &[u8]) {
    buf[at..at + bytes.len()].copy_from_slice(bytes);
}

#[derive(Default)]
struct Asm(Vec<u8>);

impl Asm {
    fn push_imm32(&mut self, value: u32) {
        self.0.push(0x68);
        self.0.extend_from_slice(&value.to_le_bytes());
    }
    fn push_imm8(&mut self, value: u8) {
        self.0.extend_from_slice(&[0x6A, value]);
    }
    fn call_slot(&mut self, slot: u32) {
        self.0.extend_from_slice(&[0xFF, 0x15]);
        self.0.extend_from_slice(&slot.to_le_bytes());
    }
    fn load_eax(&mut self, from: u32) {
        self.0.push(0xA1);
        self.0.extend_from_slice(&from.to_le_bytes());
    }
    fn store_eax(&mut self, to: u32) {
        self.0.push(0xA3);
        self.0.extend_from_slice(&to.to_le_bytes());
    }
    fn store_imm32(&mut self, to: u32, value: u32) {
        self.0.extend_from_slice(&[0xC7, 0x05]);
        self.0.extend_from_slice(&to.to_le_bytes());
        self.0.extend_from_slice(&value.to_le_bytes());
    }
}

/// The packed PE32. `host_file` is a path the stub tries to open.
fn sample(host_file: &str) -> Vec<u8> {
    let mut stub = vec![0u8; 0x800];

    // Strings: the DLL name, two symbol names and the host path.
    let mut cursor = STRINGS;
    let mut string = |stub: &mut Vec<u8>, text: &str| {
        let at = cursor;
        put(stub, at as usize, text.as_bytes());
        cursor += text.len() as u32 + 1;
        assert!(cursor < 0x800, "strings outgrew the stub section");
        STUB + at
    };
    let dll = string(&mut stub, "kernel32.dll");
    let tick64 = string(&mut stub, "GetTickCount64");
    let sleep = string(&mut stub, "Sleep");
    let path = string(&mut stub, host_file);

    // One import descriptor, its lookup table, IAT and hint/name entries.
    let rva = |offset: u32| 0x1000 + offset;
    let mut hint = HINTS;
    for (index, name) in IMPORTS.iter().enumerate() {
        let entry = rva(hint).to_le_bytes();
        put(&mut stub, ILT as usize + index * 4, &entry);
        put(&mut stub, IAT as usize + index * 4, &entry);
        put(&mut stub, hint as usize + 2, name.as_bytes());
        hint += (2 + name.len() as u32 + 1).next_multiple_of(2);
    }
    assert!(hint <= STRINGS);
    let d = DESCRIPTORS as usize;
    put(&mut stub, d, &rva(ILT).to_le_bytes());
    put(&mut stub, d + 12, &(dll - BASE).to_le_bytes());
    put(&mut stub, d + 16, &rva(IAT).to_le_bytes());

    let mut asm = Asm::default();
    // ebx = GetModuleHandleA("kernel32.dll")
    asm.push_imm32(dll);
    asm.call_slot(iat(4));
    asm.0.extend_from_slice(&[0x89, 0xC3]);
    // PROC_SLOT = GetProcAddress(ebx, "GetTickCount64")
    asm.push_imm32(tick64);
    asm.0.push(0x53);
    asm.call_slot(iat(5));
    asm.store_eax(PROC_SLOT);
    // STALE_SLOT = GetProcAddress(ebx, "Sleep"), then reused for data.
    asm.push_imm32(sleep);
    asm.0.push(0x53);
    asm.call_slot(iat(5));
    asm.store_eax(STALE_SLOT);
    asm.store_imm32(STALE_SLOT, 0x1234_5678);
    // COPY_SLOT = the pointer in the Sleep IAT slot.
    asm.load_eax(iat(1));
    asm.store_eax(COPY_SLOT);
    // The GetTickCount IAT slot becomes data.
    asm.store_imm32(iat(2), 0xDEAD_BEEF);
    // HANDLE_SLOT = CreateFileA(path, GENERIC_READ, SHARE_READ, 0,
    //                           OPEN_EXISTING, 0, 0)
    asm.push_imm8(0);
    asm.push_imm8(0);
    asm.push_imm8(3);
    asm.push_imm8(0);
    asm.push_imm8(1);
    asm.push_imm32(0x8000_0000);
    asm.push_imm32(path);
    asm.call_slot(iat(3));
    asm.store_eax(HANDLE_SLOT);
    // "Unpack" `nop; nop; jmp $` into the empty section and jump to it.
    asm.store_imm32(ORIG, 0xFEEB_9090);
    asm.0.push(0xB8);
    asm.0.extend_from_slice(&ORIG.to_le_bytes());
    asm.0.extend_from_slice(&[0xFF, 0xE0]);
    assert!(asm.0.len() < DESCRIPTORS as usize);
    put(&mut stub, 0, &asm.0);

    pe32(
        rva(DESCRIPTORS),
        &[
            Section {
                name: b".stub",
                rva: 0x1000,
                flags: 0xE000_0020,
                data: &stub,
            },
            ORIG_SECTION,
        ],
    )
}

struct Section<'a> {
    name: &'a [u8],
    rva: u32,
    flags: u32,
    data: &'a [u8],
}

/// Empty, writable and executable: where the stubs "unpack" to.
const ORIG_SECTION: Section<'static> = Section {
    name: b".orig",
    rva: 0x2000,
    flags: 0xE000_0080,
    data: &[],
};

/// A PE32 at [`BASE`] with entry RVA `0x1000`. Each section spans a page and
/// their data follows the headers in order.
fn pe32(import_directory: u32, sections: &[Section]) -> Vec<u8> {
    let mut file = vec![0u8; 0x400];
    put(&mut file, 0, b"MZ");
    put(&mut file, 0x3C, &0x40u32.to_le_bytes());
    put(&mut file, 0x40, b"PE\0\0");
    let coff = 0x44;
    put(&mut file, coff, &0x014Cu16.to_le_bytes());
    put(&mut file, coff + 2, &(sections.len() as u16).to_le_bytes());
    put(&mut file, coff + 16, &0xE0u16.to_le_bytes());
    put(&mut file, coff + 18, &0x0102u16.to_le_bytes());
    let opt = coff + 20;
    let size_of_image = sections.iter().map(|s| s.rva).max().unwrap_or(0) + 0x1000;
    put(&mut file, opt, &0x010Bu16.to_le_bytes());
    put(&mut file, opt + 16, &0x1000u32.to_le_bytes()); // entry RVA
    put(&mut file, opt + 28, &BASE.to_le_bytes());
    put(&mut file, opt + 32, &0x1000u32.to_le_bytes()); // SectionAlignment
    put(&mut file, opt + 36, &0x200u32.to_le_bytes()); // FileAlignment
    put(&mut file, opt + 48, &6u16.to_le_bytes()); // subsystem version
    put(&mut file, opt + 56, &size_of_image.to_le_bytes());
    put(&mut file, opt + 60, &0x400u32.to_le_bytes()); // SizeOfHeaders
    put(&mut file, opt + 68, &3u16.to_le_bytes()); // console
    put(&mut file, opt + 92, &16u32.to_le_bytes()); // directories
    put(&mut file, opt + 96 + 8, &import_directory.to_le_bytes());
    put(&mut file, opt + 96 + 12, &40u32.to_le_bytes());
    let mut raw = 0x400u32;
    for (index, section) in sections.iter().enumerate() {
        let at = opt + 0xE0 + index * 40;
        let size = section.data.len() as u32;
        let pointer = if size == 0 { 0 } else { raw };
        put(&mut file, at, section.name);
        put(&mut file, at + 8, &0x1000u32.to_le_bytes());
        put(&mut file, at + 12, &section.rva.to_le_bytes());
        put(&mut file, at + 16, &size.to_le_bytes());
        put(&mut file, at + 20, &pointer.to_le_bytes());
        put(&mut file, at + 36, &section.flags.to_le_bytes());
        raw += size;
    }
    for section in sections {
        file.extend_from_slice(section.data);
    }
    file
}

/// `.rdata` of [`layout_sample`] and its two IAT slots.
const RDATA: u32 = BASE + 0x3000;
const RDATA_SLEEP: u32 = RDATA + 0x60;
const RDATA_GET_PROC: u32 = RDATA + 0x64;
const READ_ONLY_DATA: u32 = 0x4000_0040;
const WRITABLE_DATA: u32 = 0xC000_0040;

/// The layout a linker emits: code in `.text`, the import tables in their own
/// `.rdata`, and the empty `.orig`. The stub copies the `Sleep` pointer,
/// resolves `proc_name`, writes code into `.orig` and jumps there.
fn layout_sample(rdata_flags: u32, proc_name: &str) -> Vec<u8> {
    let rva = |offset: u32| 0x3000 + offset;
    let mut rdata = vec![0u8; 0x800];
    let mut hint = 0x80u32;
    for (index, name) in ["Sleep", "GetProcAddress"].iter().enumerate() {
        let entry = rva(hint).to_le_bytes();
        put(&mut rdata, 0x40 + index * 4, &entry);
        put(&mut rdata, 0x60 + index * 4, &entry);
        put(&mut rdata, hint as usize + 2, name.as_bytes());
        hint += (2 + name.len() as u32 + 1).next_multiple_of(2);
    }
    put(&mut rdata, 0xC0, b"kernel32.dll");
    put(&mut rdata, 0x100, proc_name.as_bytes());
    put(&mut rdata, 0, &rva(0x40).to_le_bytes());
    put(&mut rdata, 12, &rva(0xC0).to_le_bytes());
    put(&mut rdata, 16, &rva(0x60).to_le_bytes());

    let mut asm = Asm::default();
    asm.load_eax(RDATA_SLEEP);
    asm.store_eax(COPY_SLOT);
    asm.push_imm32(RDATA + 0x100);
    asm.push_imm8(0);
    asm.call_slot(RDATA_GET_PROC);
    asm.store_eax(PROC_SLOT);
    asm.store_imm32(ORIG, 0xFEEB_9090);
    asm.0.push(0xB8);
    asm.0.extend_from_slice(&ORIG.to_le_bytes());
    asm.0.extend_from_slice(&[0xFF, 0xE0]);
    let mut text = asm.0;
    text.resize(0x200, 0);

    pe32(
        rva(0),
        &[
            Section {
                name: b".text",
                rva: 0x1000,
                flags: 0x6000_0020,
                data: &text,
            },
            ORIG_SECTION,
            Section {
                name: b".rdata",
                rva: 0x3000,
                flags: rdata_flags,
                data: &rdata,
            },
        ],
    )
}

fn emulator(bytes: Vec<u8>) -> Emulator {
    let binary = LoadedBinary::from_bytes(bytes, "sample.exe".to_string()).expect("load");
    let mut state = MachineState::new();
    let info = load_pe(&mut state, &binary).expect("load_pe");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu =
        Emulator::new(state, binary, sleigh, arch, Box::new(WindowsEnv::new())).expect("emulator");
    emu.apply_windows_image(info).expect("image");
    emu.set_host_stdout_echo(false);
    emu
}

fn limits() -> UnpackLimits {
    UnpackLimits {
        max_instructions: 100_000,
        ..UnpackLimits::default()
    }
}

fn word(emu: &mut Emulator, at: u32) -> u32 {
    let ram = emu.state.ram_space();
    let bytes = emu.state.read_space(ram, u64::from(at), 4).expect("read");
    u32::from_le_bytes(bytes.try_into().unwrap())
}

/// A host file with a known secret, removed on drop.
struct HostFile(std::path::PathBuf);

impl HostFile {
    fn new(tag: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("fission-unpack-{}-{tag}", std::process::id()));
        std::fs::write(&path, b"TOPSECRET").expect("host file");
        Self(path)
    }
    fn guest_path(&self) -> &str {
        self.0.to_str().expect("utf-8 temp path")
    }
}

impl Drop for HostFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn unpack(tag: &str) -> (Emulator, EmulatedUnpackResult, Vec<u8>) {
    let host = HostFile::new(tag);
    let bytes = sample(host.guest_path());
    let mut emu = emulator(bytes.clone());
    let result = emulate_unpack(&mut emu, &limits()).expect("the stub reaches its OEP");
    assert_eq!(result.oep, u64::from(ORIG));
    (emu, result, bytes)
}

/// `(dll, symbol)` recorded for `slot`, the DLL lower-cased.
fn import_at(result: &EmulatedUnpackResult, slot: u32) -> Option<(Option<String>, String)> {
    result
        .imports
        .iter()
        .find(|i| i.slot_address == u64::from(slot))
        .map(|i| {
            (
                i.module.as_ref().map(|m| m.to_ascii_lowercase()),
                i.symbol.clone(),
            )
        })
}

fn kernel32(symbol: &str) -> Option<(Option<String>, String)> {
    Some((Some("kernel32.dll".to_string()), symbol.to_string()))
}

#[test]
fn import_slots_the_stub_left_alone_are_kept() {
    let (_, result, _) = unpack("untouched");
    assert_eq!(import_at(&result, iat(0)), kernel32("ExitProcess"));
    assert_eq!(import_at(&result, iat(3)), kernel32("CreateFileA"));
}

#[test]
fn a_copied_export_stub_pointer_is_an_import() {
    let (_, result, _) = unpack("copied");
    assert_eq!(import_at(&result, COPY_SLOT), kernel32("Sleep"));
}

#[test]
fn a_slot_reused_for_data_is_not_an_import() {
    let (_, result, _) = unpack("reused");
    assert_eq!(import_at(&result, STALE_SLOT), None);
    assert_eq!(import_at(&result, iat(2)), None);
}

#[test]
fn a_run_time_resolution_through_a_module_handle_keeps_the_dll() {
    let (_, result, _) = unpack("resolved");
    assert_eq!(import_at(&result, PROC_SLOT), kernel32("GetTickCount64"));
}

#[test]
fn the_stub_cannot_open_host_files() {
    let (mut emu, _, _) = unpack("hostfile");
    assert_eq!(word(&mut emu, HANDLE_SLOT), u32::MAX);
}

#[test]
fn the_rebuilt_image_imports_what_was_observed() {
    let (_, result, packed) = unpack("rebuild");
    let derived = derived_from_emulated(&packed, &result).expect("rebuild");
    let rebuilt = LoadedBinary::from_derived_image(derived, "rebuilt.exe".to_string())
        .expect("the rebuilt image loads");
    let names: Vec<String> = rebuilt
        .inner()
        .iat_symbols
        .values()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    for wanted in ["exitprocess", "sleep", "gettickcount64"] {
        assert!(
            names.iter().any(|name| name.ends_with(wanted)),
            "{wanted} missing from {names:?}"
        );
    }
}

/// The usual MSVC layout: the IAT is in a section nothing may write, and the
/// unpack has to repoint it all the same.
#[test]
fn an_image_with_a_read_only_iat_unpacks() {
    let mut emu = emulator(layout_sample(READ_ONLY_DATA, "GetTickCount"));
    let result = emulate_unpack(&mut emu, &limits()).expect("the stub reaches its OEP");
    assert_eq!(result.oep, u64::from(ORIG));
    assert_eq!(import_at(&result, RDATA_SLEEP), kernel32("Sleep"));
    assert_eq!(import_at(&result, COPY_SLOT), kernel32("Sleep"));
    assert_eq!(
        import_at(&result, PROC_SLOT),
        Some((None, "GetTickCount".to_string()))
    );
    // The section is still read-only to the guest.
    assert_eq!(emu.state.writable_len(u64::from(RDATA_SLEEP), 4), 0);
}

#[test]
fn an_over_long_import_name_is_not_recorded() {
    let name = "A".repeat(1025);
    let mut emu = emulator(layout_sample(WRITABLE_DATA, &name));
    let result = emulate_unpack(&mut emu, &limits()).expect("the stub reaches its OEP");
    assert_eq!(import_at(&result, COPY_SLOT), kernel32("Sleep"));
    assert_eq!(import_at(&result, PROC_SLOT), None);
    assert!(
        result.limitations.iter().any(|l| l.contains("longer than")),
        "{:?}",
        result.limitations
    );
}

#[test]
fn the_callers_budgets_are_restored() {
    let host = HostFile::new("budgets");
    let mut emu = emulator(sample(host.guest_path()));
    let deadline = Instant::now() + Duration::from_secs(3_600);
    emu.max_inst = Some(50_000_000);
    emu.deadline = Some(deadline);
    emulate_unpack(&mut emu, &limits()).expect("oep");
    assert_eq!(emu.max_inst, Some(50_000_000));
    assert_eq!(emu.deadline, Some(deadline));
}

#[test]
fn an_ordinary_run_keeps_the_trampolines_in_the_import_table() {
    let host = HostFile::new("plain");
    let mut emu = emulator(sample(host.guest_path()));
    let (start, end) = emu.os.magic_range();
    for index in 0..IMPORTS.len() as u32 {
        let value = u64::from(word(&mut emu, iat(index)));
        assert!(
            (start..end).contains(&value),
            "IAT slot {index} holds {value:#x}"
        );
    }
}
