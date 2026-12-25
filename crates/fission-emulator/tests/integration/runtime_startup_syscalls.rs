//! The syscalls a language runtime makes before `main`, through the same
//! `dispatch_hle("syscall")` path a guest's `syscall` instruction reaches.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::linux::syscall_conv::SyscallAbi;
use fission_emulator::os::{LinuxEnv, OsEnvironment};
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x1000;
const DATA: u64 = 0x10000;

fn machine() -> Emulator {
    let language = "x86:LE:64:default";
    let code = [0u8; 8];
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.to_vec()))
        .format("raw")
        .is_64bit(true)
        .image_base(CODE)
        .entry_point(CODE)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: CODE,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .arch_spec(language)
        .build()
        .expect("build raw binary");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("a frontend");
    let arch = ArchInfo::from_language_id(language, Some(&binary)).expect("ArchInfo");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        arch,
        Box::new(LinuxEnv::new()),
    )
    .expect("emulator");
    emu.state
        .page_map
        .map_region(DATA, 0x2000, prot::READ | prot::WRITE | prot::VALID, true);
    emu
}

fn syscall(emu: &mut Emulator, number: u64, args: &[u64]) -> i64 {
    let abi = SyscallAbi::try_for_arch(&emu.arch).expect("syscall ABI");
    emu.write_register_u64(abi.number, number).unwrap();
    for (register, value) in abi.args.iter().zip(args) {
        emu.write_register_u64(register, *value).unwrap();
    }
    LinuxEnv::new()
        .dispatch_hle(emu, "syscall")
        .expect("syscall dispatch");
    emu.read_register_u64(abi.result).unwrap() as i64
}

fn write(emu: &mut Emulator, addr: u64, bytes: &[u8]) {
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, addr, bytes).unwrap();
}

fn read(emu: &mut Emulator, addr: u64, len: usize) -> Vec<u8> {
    let ram = emu.state.ram_space();
    emu.state.read_space(ram, addr, len).unwrap()
}

fn pollfd(fd: i32, events: u16) -> [u8; 8] {
    let mut entry = [0u8; 8];
    entry[..4].copy_from_slice(&fd.to_le_bytes());
    entry[4..6].copy_from_slice(&events.to_le_bytes());
    entry
}

/// Rust's std polls descriptors 0-2 for `POLLNVAL` and aborts on an error.
#[test]
fn poll_reports_open_descriptors_and_rejects_closed_ones() {
    let mut emu = machine();
    for (index, (fd, events)) in [(0, 0), (1, 4), (9, 0)].into_iter().enumerate() {
        write(&mut emu, DATA + 8 * index as u64, &pollfd(fd, events));
    }
    assert_eq!(syscall(&mut emu, 7, &[DATA, 3, 0]), 2);
    let revents = |emu: &mut Emulator, index: u64| {
        u16::from_le_bytes(read(emu, DATA + 8 * index + 6, 2).try_into().unwrap())
    };
    assert_eq!(revents(&mut emu, 0), 0);
    assert_eq!(revents(&mut emu, 1), 4); // POLLOUT
    assert_eq!(revents(&mut emu, 2), 0x20); // POLLNVAL
}

/// Go reads the flags of descriptors 0-2 and aborts unless each is open.
#[test]
fn fcntl_answers_for_the_standard_descriptors() {
    let mut emu = machine();
    assert_eq!(syscall(&mut emu, 72, &[0, 1, 0]), 0); // F_GETFD
    assert_eq!(syscall(&mut emu, 72, &[1, 3, 0]), 1); // F_GETFL: O_WRONLY
    assert_eq!(syscall(&mut emu, 72, &[9, 1, 0]), -9); // EBADF
}

#[test]
fn a_sleep_moves_the_guest_clock() {
    let mut emu = machine();
    let mut request = [0u8; 16];
    request[..8].copy_from_slice(&2u64.to_le_bytes());
    write(&mut emu, DATA, &request);
    let seconds = |emu: &mut Emulator| {
        assert_eq!(syscall(emu, 228, &[1, DATA + 0x100]), 0);
        u64::from_le_bytes(read(emu, DATA + 0x100, 8).try_into().unwrap())
    };
    let before = seconds(&mut emu);
    assert_eq!(syscall(&mut emu, 35, &[DATA, 0]), 0);
    assert_eq!(seconds(&mut emu) - before, 2);
}

#[test]
fn madvise_dontneed_leaves_anonymous_pages_zero() {
    let mut emu = machine();
    write(&mut emu, DATA + 0x1000, &[0xaa; 8]);
    assert_eq!(syscall(&mut emu, 28, &[DATA + 0x1000, 0x1000, 4]), 0);
    assert_eq!(read(&mut emu, DATA + 0x1000, 8), [0; 8]);
}
