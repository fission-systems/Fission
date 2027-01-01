//! PA-RISC Linux execution against `qemu-hppa`: the fixture's cases cover the
//! SLEIGH nullification, condition, carry, floating-point and store-bytes
//! semantics, the gateway page and the upward-growing process stack.

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_loader::loader::{DataBuffer, LoadedBinary, LoadedBinaryBuilder};
use fission_sleigh::runtime::RuntimeSleighFrontend;

/// Standard output of `fixtures/parisc/semantics.elf` under `qemu-hppa`.
const EXPECTED: &str = include_str!("../../fixtures/parisc/expected.txt");

#[test]
fn parisc_semantics_match_qemu() {
    let elf = include_bytes!("../../fixtures/parisc/semantics.elf");
    let binary = LoadedBinary::from_bytes(elf.to_vec(), "semantics.elf".into()).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("image");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("ArchInfo");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(100_000));
    emu.apply_linux_image(info).expect("apply image");
    emu.run().expect("run");

    let words: Vec<String> = emu
        .guest_stdout_bytes()
        .chunks(4)
        .map(|word| word.iter().map(|b| format!("{b:02x}")).collect())
        .collect();
    let expected: Vec<&str> = EXPECTED.lines().collect();
    let wrong: Vec<String> = expected
        .iter()
        .enumerate()
        .filter(|&(i, want)| words.get(i).map(String::as_str) != Some(*want))
        .map(|(i, want)| format!("word {i}: qemu {want}, got {:?}", words.get(i)))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(words.len(), expected.len());
    assert_eq!(emu.exit_code, Some(3), "{}", emu.metrics.summary_line());
}

/// `bv,n` transfers at once: it must not leave the next address's decode
/// context saying it may be nullified.
#[test]
fn parisc_bv_n_commits_no_nullification() {
    // bv,n r0(rp); ldi 0,ret0
    let code = [0xe8, 0x40, 0xc0, 0x02, 0x34, 0x1c, 0x00, 0x00];
    let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.to_vec()))
        .format("raw")
        .arch_spec("pa-risc:BE:32:default")
        .build()
        .expect("raw binary");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontends")
        .into_iter()
        .next()
        .expect("frontend");
    let decoded = sleigh.decode_window(&code, 0x1000, 1).expect("decode");
    assert!(
        decoded[0].pending_context_commits.is_empty(),
        "{:?}",
        decoded[0].pending_context_commits
    );
}
