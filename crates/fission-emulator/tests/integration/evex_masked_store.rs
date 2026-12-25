//! EVEX stores under an opmask (`k1`) write the enabled elements only.
//!
//! The Intel SDM (Vol. 1, 15.6.1 "Opmask Registers", and each instruction's
//! operation section, Vol. 2) says a memory destination under merging-masking
//! keeps the disabled elements: they are not written, and a fault on a disabled
//! element is suppressed. So the expected bytes here are the source elements
//! where the mask bit is set and the previous memory everywhere else, and a
//! disabled element that lands on an unmapped page is no fault. The VM and the
//! CI machines have no AVX-512, so the SDM is the oracle.
//!
//! Forms whose value comes from a userop (truncating moves, `VEXTRACT*`,
//! `VCVTPS2PH`) run under `ContinueAsZero`. Nothing computes the userop's value,
//! so what is stored is what the result register held, zero in a new machine,
//! and what the masking does to memory is what is checked.

use std::path::PathBuf;

use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::LinuxEnv;
use fission_emulator::pcode::page_map::prot;
use fission_emulator::{MachineState, UnansweredUseropPolicy};
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x5000_0000;
/// One read/write page; the page after it is left unmapped.
const DATA: u64 = 0x5001_0000;
const PAGE: u64 = 0x1000;
/// What memory holds before the instruction.
const FILL: u8 = 0xAA;
/// Bytes of memory looked at around the destination.
const WINDOW: usize = 0x80;

fn machine(code: &[u8]) -> Emulator {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("load");
    let mut state = MachineState::new();
    let info = fission_emulator::os::linux::loader::load_elf(&mut state, &binary).expect("elf");
    let load_spec = binary.load_spec().expect("spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(1));
    emu.apply_linux_image(info).expect("image");

    emu.state.page_map.map_region(CODE, PAGE, prot::RX, true);
    emu.state.page_map.map_region(DATA, PAGE, prot::RW, true);
    let ram = emu.state.ram_space();
    let mut bytes = code.to_vec();
    bytes.resize(0x40, 0x90);
    let enforce = std::mem::replace(&mut emu.state.enforce_page_faults, false);
    emu.state.write_space(ram, CODE, &bytes).expect("code");
    emu.state.enforce_page_faults = enforce;
    emu.pc = CODE;
    emu
}

fn register(emu: &Emulator, name: &str) -> (u64, u64, u32) {
    *emu.register_map
        .get(name)
        .unwrap_or_else(|| panic!("missing register {name}"))
}

fn write_reg(emu: &mut Emulator, name: &str, bytes: &[u8]) {
    let (space, offset, size) = register(emu, name);
    assert!(bytes.len() <= size as usize);
    emu.state
        .write_space(space, offset, bytes)
        .expect("write register");
}

fn read_reg(emu: &mut Emulator, name: &str) -> Vec<u8> {
    let (space, offset, size) = register(emu, name);
    emu.state
        .read_space(space, offset, size as usize)
        .expect("read register")
}

/// Distinct bytes, none equal to `FILL` or zero.
fn source() -> [u8; 64] {
    std::array::from_fn(|i| 0x11 + i as u8)
}

fn fill(emu: &mut Emulator, address: u64, len: usize) {
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, address, &vec![FILL; len])
        .expect("fill");
}

fn memory(emu: &mut Emulator, address: u64, len: usize) -> Vec<u8> {
    let ram = emu.state.ram_space();
    emu.state.read_space(ram, address, len).expect("read")
}

/// Run one instruction with `RDI = rdi`, `K1 = k1` and `ZMM0` set to
/// [`source`]. The userop forms need `past_userops` (`ContinueAsZero`).
fn run_at(code: &[u8], rdi: u64, k1: u64, past_userops: bool) -> anyhow::Result<Emulator> {
    let mut emu = machine(code);
    if past_userops {
        emu.set_unanswered_userop_policy(UnansweredUseropPolicy::ContinueAsZero);
    }
    emu.write_register_u64("RDI", rdi).unwrap();
    emu.write_register_u64("K1", k1).unwrap();
    write_reg(&mut emu, "ZMM0", &source());
    let mapped = (DATA + PAGE).saturating_sub(rdi).min(WINDOW as u64) as usize;
    fill(&mut emu, rdi, mapped);
    emu.run()?;
    assert_eq!(emu.inst_count, 1, "ran the instruction");
    Ok(emu)
}

/// The bytes `WINDOW` holds after element `i < count` of `values` (each
/// `element` bytes) is stored where mask bit `i` is set.
fn elementwise(values: &[u8], element: usize, count: usize, mask: u64) -> Vec<u8> {
    let mut expected = vec![FILL; WINDOW];
    for i in (0..count).filter(|i| mask >> i & 1 != 0) {
        let at = i * element;
        expected[at..at + element].copy_from_slice(&values[at..at + element]);
    }
    expected
}

/// The bytes `WINDOW` holds after the enabled elements of `values` are packed
/// from the destination on.
fn compressed(values: &[u8], element: usize, count: usize, mask: u64) -> Vec<u8> {
    let mut expected = vec![FILL; WINDOW];
    let mut at = 0;
    for i in (0..count).filter(|i| mask >> i & 1 != 0) {
        expected[at..at + element].copy_from_slice(&values[i * element..(i + 1) * element]);
        at += element;
    }
    expected
}

struct Store {
    name: &'static str,
    code: &'static [u8],
    element: usize,
    count: usize,
}

const fn store(name: &'static str, code: &'static [u8], element: usize, count: usize) -> Store {
    Store {
        name,
        code,
        element,
        count,
    }
}

/// A move stores the source register's elements.
const MOVES: &[Store] = &[
    store(
        "vmovdqu32 [rdi]{k1}, xmm0",
        &[0x62, 0xf1, 0x7e, 0x09, 0x7f, 0x07],
        4,
        4,
    ),
    store(
        "vmovdqu32 [rdi]{k1}, ymm0",
        &[0x62, 0xf1, 0x7e, 0x29, 0x7f, 0x07],
        4,
        8,
    ),
    store(
        "vmovdqu32 [rdi]{k1}, zmm0",
        &[0x62, 0xf1, 0x7e, 0x49, 0x7f, 0x07],
        4,
        16,
    ),
    store(
        "vmovdqu64 [rdi]{k1}, zmm0",
        &[0x62, 0xf1, 0xfe, 0x49, 0x7f, 0x07],
        8,
        8,
    ),
    store(
        "vmovdqu8 [rdi]{k1}, xmm0",
        &[0x62, 0xf1, 0x7f, 0x09, 0x7f, 0x07],
        1,
        16,
    ),
    store(
        "vmovdqu8 [rdi]{k1}, zmm0",
        &[0x62, 0xf1, 0x7f, 0x49, 0x7f, 0x07],
        1,
        64,
    ),
    store(
        "vmovdqu16 [rdi]{k1}, ymm0",
        &[0x62, 0xf1, 0xff, 0x29, 0x7f, 0x07],
        2,
        16,
    ),
    store(
        "vmovdqa32 [rdi]{k1}, xmm0",
        &[0x62, 0xf1, 0x7d, 0x09, 0x7f, 0x07],
        4,
        4,
    ),
    store(
        "vmovapd [rdi]{k1}, xmm0",
        &[0x62, 0xf1, 0xfd, 0x09, 0x29, 0x07],
        8,
        2,
    ),
    store(
        "vmovaps [rdi]{k1}, ymm0",
        &[0x62, 0xf1, 0x7c, 0x29, 0x29, 0x07],
        4,
        8,
    ),
    store(
        "vmovups [rdi]{k1}, zmm0",
        &[0x62, 0xf1, 0x7c, 0x49, 0x11, 0x07],
        4,
        16,
    ),
    store(
        "vmovupd [rdi]{k1}, zmm0",
        &[0x62, 0xf1, 0xfd, 0x49, 0x11, 0x07],
        8,
        8,
    ),
    store(
        "vmovsd [rdi]{k1}, xmm0",
        &[0x62, 0xf1, 0xff, 0x09, 0x11, 0x07],
        8,
        1,
    ),
    store(
        "vmovss [rdi]{k1}, xmm0",
        &[0x62, 0xf1, 0x7e, 0x09, 0x11, 0x07],
        4,
        1,
    ),
    store(
        "vmovsh [rdi]{k1}, xmm0",
        &[0x62, 0xf5, 0x7e, 0x09, 0x11, 0x07],
        2,
        1,
    ),
];

const COMPRESSES: &[Store] = &[
    store(
        "vpcompressb [rdi]{k1}, xmm0",
        &[0x62, 0xf2, 0x7d, 0x09, 0x63, 0x07],
        1,
        16,
    ),
    store(
        "vpcompressw [rdi]{k1}, ymm0",
        &[0x62, 0xf2, 0xfd, 0x29, 0x63, 0x07],
        2,
        16,
    ),
    store(
        "vpcompressd [rdi]{k1}, xmm0",
        &[0x62, 0xf2, 0x7d, 0x09, 0x8b, 0x07],
        4,
        4,
    ),
    store(
        "vpcompressd [rdi]{k1}, zmm0",
        &[0x62, 0xf2, 0x7d, 0x49, 0x8b, 0x07],
        4,
        16,
    ),
    store(
        "vpcompressq [rdi]{k1}, ymm0",
        &[0x62, 0xf2, 0xfd, 0x29, 0x8b, 0x07],
        8,
        4,
    ),
    store(
        "vcompressps [rdi]{k1}, zmm0",
        &[0x62, 0xf2, 0x7d, 0x49, 0x8a, 0x07],
        4,
        16,
    ),
];

/// The value is a userop's, which reads as zero here; `element` is the
/// destination's.
const USEROP_STORES: &[Store] = &[
    store(
        "vpmovqb [rdi]{k1}, xmm0",
        &[0x62, 0xf2, 0x7e, 0x09, 0x32, 0x07],
        1,
        2,
    ),
    store(
        "vpmovdb [rdi]{k1}, zmm0",
        &[0x62, 0xf2, 0x7e, 0x49, 0x31, 0x07],
        1,
        16,
    ),
    store(
        "vpmovwb [rdi]{k1}, ymm0",
        &[0x62, 0xf2, 0x7e, 0x29, 0x30, 0x07],
        1,
        16,
    ),
    store(
        "vpmovqd [rdi]{k1}, ymm0",
        &[0x62, 0xf2, 0x7e, 0x29, 0x35, 0x07],
        4,
        4,
    ),
    store(
        "vpmovusqd [rdi]{k1}, xmm0",
        &[0x62, 0xf2, 0x7e, 0x09, 0x15, 0x07],
        4,
        2,
    ),
    store(
        "vpmovsqw [rdi]{k1}, zmm0",
        &[0x62, 0xf2, 0x7e, 0x49, 0x24, 0x07],
        2,
        8,
    ),
    store(
        "vextractf32x4 [rdi]{k1}, ymm0, 1",
        &[0x62, 0xf3, 0x7d, 0x29, 0x19, 0x07, 0x01],
        4,
        4,
    ),
    store(
        "vextracti64x4 [rdi]{k1}, zmm0, 1",
        &[0x62, 0xf3, 0xfd, 0x49, 0x3b, 0x07, 0x01],
        8,
        4,
    ),
    store(
        "vcvtps2ph [rdi]{k1}, xmm0, 0",
        &[0x62, 0xf3, 0x7d, 0x09, 0x1d, 0x07, 0x00],
        2,
        4,
    ),
    store(
        "vcvtps2ph [rdi]{k1}, zmm0, 0",
        &[0x62, 0xf3, 0x7d, 0x49, 0x1d, 0x07, 0x00],
        2,
        16,
    ),
];

/// Alternating, sparse, dense, first only, last only, none.
const MASKS: &[u64] = &[
    0x5555_5555_5555_5555,
    0x8040_2010_0804_0201,
    0xfffe_fffe_fffe_fffe,
    1,
    u64::MAX,
    0,
];

fn check(stores: &[Store], userops: bool, expected: impl Fn(&Store, u64) -> Vec<u8>) {
    let mut wrong = Vec::new();
    for case in stores {
        let last = 1u64 << (case.count - 1);
        for &mask in MASKS.iter().chain([&last]) {
            match run_at(case.code, DATA, mask, userops) {
                Ok(mut emu) => {
                    let actual = memory(&mut emu, DATA, WINDOW);
                    let expected = expected(case, mask);
                    if actual != expected {
                        wrong.push(format!(
                            "{} with k1={mask:#x}: memory {:02x?}, expected {:02x?}",
                            case.name,
                            &actual[..case.element * case.count],
                            &expected[..case.element * case.count],
                        ));
                        break;
                    }
                }
                Err(error) => {
                    wrong.push(format!("{} with k1={mask:#x}: {error:#}", case.name));
                    break;
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn a_masked_move_stores_the_enabled_elements_only() {
    check(MOVES, false, |case, mask| {
        elementwise(&source(), case.element, case.count, mask)
    });
}

#[test]
fn a_masked_compress_packs_the_enabled_elements_and_writes_no_more() {
    check(COMPRESSES, false, |case, mask| {
        compressed(&source(), case.element, case.count, mask)
    });
}

#[test]
fn a_masked_converting_store_writes_the_enabled_elements_only() {
    check(USEROP_STORES, true, |case, mask| {
        elementwise(&[0; 64], case.element, case.count, mask)
    });
}

/// The disabled elements may lie on a page that is not there.
#[test]
fn a_disabled_element_on_an_unmapped_page_is_no_fault() {
    let mut wrong = Vec::new();
    for (stores, userops) in [(MOVES, false), (USEROP_STORES, true)] {
        for case in stores {
            // Only element 0 is enabled, and it is the last thing in the page.
            let rdi = DATA + PAGE - case.element as u64;
            match run_at(case.code, rdi, 1, userops) {
                Ok(mut emu) => {
                    let value: &[u8] = if userops { &[0; 64] } else { &source() };
                    let stored = memory(&mut emu, rdi, case.element);
                    if stored != value[..case.element] {
                        wrong.push(format!("{}: stored {stored:02x?}", case.name));
                    }
                }
                Err(error) => wrong.push(format!("{}: {error:#}", case.name)),
            }
        }
    }
    for case in COMPRESSES {
        // One element enabled, far from the start of the source: it is packed
        // at the destination, the last thing in the page.
        let rdi = DATA + PAGE - case.element as u64;
        let mask = 1u64 << (case.count - 1);
        match run_at(case.code, rdi, mask, false) {
            Ok(mut emu) => {
                let from = (case.count - 1) * case.element;
                let stored = memory(&mut emu, rdi, case.element);
                if stored != source()[from..from + case.element] {
                    wrong.push(format!("{}: stored {stored:02x?}", case.name));
                }
            }
            Err(error) => wrong.push(format!("{}: {error:#}", case.name)),
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// The contrast that makes the test above mean something: an enabled element
/// on the unmapped page does fault.
#[test]
fn an_enabled_element_on_an_unmapped_page_faults() {
    const SIGSEGV: i32 = 11;
    // vmovdqu32 [rdi]{k1}, xmm0 with element 2 on the next page.
    let mut emu = machine(&[0x62, 0xf1, 0x7e, 0x09, 0x7f, 0x07]);
    emu.write_register_u64("RDI", DATA + PAGE - 8).unwrap();
    emu.write_register_u64("K1", 0b0100).unwrap();
    emu.run().expect("run");
    assert_eq!((emu.exit_signal, emu.inst_count), (Some(SIGSEGV), 0));
}

/// A compressed 8-bit displacement counts in units of the memory operand's
/// size (SDM Vol. 2A, Table 2-34 and 2-35).
#[test]
fn a_masked_store_with_a_displacement_stores_where_it_says() {
    const AT: usize = 0x40;
    // Each stores at [rdi+0x40] under k1 = 0b0110 (element 1 and 2 enabled;
    // the scalar has element 0 only, so it uses k1 = 1).
    let cases: &[(Store, u64, bool)] = &[
        (
            store(
                "vmovdqu32 [rdi+0x40]{k1}, xmm0",
                &[0x62, 0xf1, 0x7e, 0x09, 0x7f, 0x47, 0x04],
                4,
                4,
            ),
            0b0110,
            false,
        ),
        (
            store(
                "vmovsh [rdi+0x40]{k1}, xmm0",
                &[0x62, 0xf5, 0x7e, 0x09, 0x11, 0x47, 0x20],
                2,
                1,
            ),
            1,
            false,
        ),
        (
            store(
                "vpcompressb [rdi+0x40]{k1}, xmm0",
                &[0x62, 0xf2, 0x7d, 0x09, 0x63, 0x47, 0x40],
                1,
                16,
            ),
            0b0110,
            false,
        ),
        (
            store(
                "vpcompressw [rdi+0x40]{k1}, ymm0",
                &[0x62, 0xf2, 0xfd, 0x29, 0x63, 0x47, 0x20],
                2,
                16,
            ),
            0b0110,
            false,
        ),
        (
            store(
                "vextractf32x4 [rdi+0x40]{k1}, ymm0, 1",
                &[0x62, 0xf3, 0x7d, 0x29, 0x19, 0x47, 0x04, 0x01],
                4,
                4,
            ),
            0b0110,
            true,
        ),
        (
            store(
                "vextractf32x8 [rdi+0x40]{k1}, zmm0, 1",
                &[0x62, 0xf3, 0x7d, 0x49, 0x1b, 0x47, 0x02, 0x01],
                4,
                8,
            ),
            0b0110,
            true,
        ),
        (
            store(
                "vextracti64x4 [rdi+0x40]{k1}, zmm0, 1",
                &[0x62, 0xf3, 0xfd, 0x49, 0x3b, 0x47, 0x02, 0x01],
                8,
                4,
            ),
            0b0110,
            true,
        ),
    ];
    let mut wrong = Vec::new();
    for (case, mask, userops) in cases {
        let value: [u8; 64] = if *userops { [0; 64] } else { source() };
        let stored = if case.name.starts_with("vpcompress") {
            compressed(&value, case.element, case.count, *mask)
        } else {
            elementwise(&value, case.element, case.count, *mask)
        };
        match run_at(case.code, DATA, *mask, *userops) {
            Ok(mut emu) => {
                let mut expected = vec![FILL; WINDOW];
                expected[AT..].copy_from_slice(&stored[..WINDOW - AT]);
                let actual = memory(&mut emu, DATA, WINDOW);
                if actual != expected {
                    let at = actual.iter().zip(&expected).position(|(a, e)| a != e);
                    wrong.push(format!("{}: first difference at {at:x?}", case.name));
                }
            }
            Err(error) => wrong.push(format!("{}: {error:#}", case.name)),
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// `VPMOVQD xmm1/m64, xmm2` stores two doublewords, so eight bytes.
#[test]
fn a_truncating_store_of_two_doublewords_writes_eight_bytes() {
    for (code, mask) in [
        // {evex} vpmovqd [rdi], xmm0
        (&[0x62, 0xf2, 0x7e, 0x08, 0x35, 0x07][..], 0),
        // vpmovqd [rdi]{k1}, xmm0
        (&[0x62, 0xf2, 0x7e, 0x09, 0x35, 0x07][..], u64::MAX),
    ] {
        let mut emu = run_at(code, DATA, mask, true).expect("run");
        let mut expected = vec![0; 8];
        expected.resize(16, FILL);
        assert_eq!(memory(&mut emu, DATA, 16), expected, "{code:02x?}");
    }
}

/// Unmasked EVEX `vmovsd [mem], xmm` stored back what memory held.
#[test]
fn an_unmasked_evex_scalar_store_stores_its_value() {
    // {evex} vmovsd [rdi], xmm0
    let mut emu = run_at(&[0x62, 0xf1, 0xff, 0x08, 0x11, 0x07], DATA, 0, false).expect("run");
    assert_eq!(memory(&mut emu, DATA, 16), {
        let mut expected = source()[..8].to_vec();
        expected.resize(16, FILL);
        expected
    });
}

/// The store-direction encodings (`0x7F`, `0x29`, `0x11`) with a register
/// destination mask it too: merged with the old value, or zeroed with `{z}`,
/// and the bits above the vector length cleared.
#[test]
fn a_masked_register_destination_merges_or_zeroes() {
    let old = [0x55u8; 64];
    let cases: &[(&str, &[u8], usize, usize, bool)] = &[
        (
            "vmovdqu32 xmm1{k1}, xmm0",
            &[0x62, 0xf1, 0x7e, 0x09, 0x7f, 0xc1],
            4,
            4,
            false,
        ),
        (
            "vmovdqu32 xmm1{k1}{z}, xmm0",
            &[0x62, 0xf1, 0x7e, 0x89, 0x7f, 0xc1],
            4,
            4,
            true,
        ),
        (
            "vmovdqu64 ymm1{k1}, ymm0",
            &[0x62, 0xf1, 0xfe, 0x29, 0x7f, 0xc1],
            8,
            4,
            false,
        ),
        (
            "vmovdqu8 zmm1{k1}, zmm0",
            &[0x62, 0xf1, 0x7f, 0x49, 0x7f, 0xc1],
            1,
            64,
            false,
        ),
        (
            "vmovdqa32 ymm1{k1}{z}, ymm0",
            &[0x62, 0xf1, 0x7d, 0xa9, 0x7f, 0xc1],
            4,
            8,
            true,
        ),
        (
            "vmovupd zmm1{k1}, zmm0",
            &[0x62, 0xf1, 0xfd, 0x49, 0x11, 0xc1],
            8,
            8,
            false,
        ),
        (
            "vmovups zmm1{k1}{z}, zmm0",
            &[0x62, 0xf1, 0x7c, 0xc9, 0x11, 0xc1],
            4,
            16,
            true,
        ),
    ];
    let mut wrong = Vec::new();
    for &(name, code, element, count, zeroing) in cases {
        let mask = 0x5555_5555_5555_5555u64 ^ 0b11;
        let mut emu = machine(code);
        emu.write_register_u64("K1", mask).unwrap();
        write_reg(&mut emu, "ZMM0", &source());
        write_reg(&mut emu, "ZMM1", &old);
        if let Err(error) = emu.run() {
            wrong.push(format!("{name}: {error:#}"));
            continue;
        }
        let mut expected = [0u8; 64];
        for i in 0..count {
            let at = i * element..(i + 1) * element;
            if mask >> i & 1 != 0 {
                expected[at.clone()].copy_from_slice(&source()[at]);
            } else if !zeroing {
                expected[at.clone()].copy_from_slice(&old[at]);
            }
        }
        let actual = read_reg(&mut emu, "ZMM1");
        if actual != expected {
            wrong.push(format!("{name}: {actual:02x?}, expected {expected:02x?}"));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// Register destinations of the same instruction families: the bits above the
/// result are zero, the masked elements are the old ones, and the destination
/// is the one the encoding names. No element is enabled, so no userop value
/// reaches the destination.
#[test]
fn a_masked_register_destination_writes_the_named_register_to_its_length() {
    let old = [0x55u8; 64];
    // name, code, k1, the bytes of the old value the destination keeps.
    let cases: &[(&str, &[u8], u64, usize)] = &[
        (
            "vpmovdw xmm1{k1}, ymm0",
            &[0x62, 0xf2, 0x7e, 0x29, 0x33, 0xc1],
            0,
            16,
        ),
        (
            "vcvtps2ph xmm1{k1}, ymm0, 0",
            &[0x62, 0xf3, 0x7d, 0x29, 0x1d, 0xc1, 0x00],
            0,
            16,
        ),
        (
            "vpmovqd xmm1{k1}, xmm0",
            &[0x62, 0xf2, 0x7e, 0x09, 0x35, 0xc1],
            0,
            8,
        ),
        // Nothing is compressed, and everything else is kept (merging).
        (
            "vpcompressd xmm1{k1}, xmm0",
            &[0x62, 0xf2, 0x7d, 0x09, 0x8b, 0xc1],
            0,
            16,
        ),
        (
            "vpcompressd ymm1{k1}, ymm0",
            &[0x62, 0xf2, 0x7d, 0x29, 0x8b, 0xc1],
            0,
            32,
        ),
        (
            "vpcompressq xmm1{k1}, xmm0",
            &[0x62, 0xf2, 0xfd, 0x09, 0x8b, 0xc1],
            0,
            16,
        ),
        (
            "vpcompressq ymm1{k1}, ymm0",
            &[0x62, 0xf2, 0xfd, 0x29, 0x8b, 0xc1],
            0,
            32,
        ),
        (
            "vpcompressd zmm1{k1}, zmm0",
            &[0x62, 0xf2, 0x7d, 0x49, 0x8b, 0xc1],
            0,
            64,
        ),
        (
            "vpcompressq zmm1{k1}, zmm0",
            &[0x62, 0xf2, 0xfd, 0x49, 0x8b, 0xc1],
            0,
            64,
        ),
        // Every element is compressed: the userop's value, which is zero.
        (
            "vpcompressq xmm1{k1}, xmm0",
            &[0x62, 0xf2, 0xfd, 0x09, 0x8b, 0xc1],
            0b11,
            0,
        ),
    ];
    let mut wrong = Vec::new();
    for &(name, code, mask, kept) in cases {
        let mut emu = machine(code);
        emu.set_unanswered_userop_policy(UnansweredUseropPolicy::ContinueAsZero);
        emu.write_register_u64("K1", mask).unwrap();
        write_reg(&mut emu, "ZMM0", &source());
        write_reg(&mut emu, "ZMM1", &old);
        if let Err(error) = emu.run() {
            wrong.push(format!("{name}: {error:#}"));
            continue;
        }
        let mut expected = [0u8; 64];
        expected[..kept].copy_from_slice(&old[..kept]);
        let actual = read_reg(&mut emu, "ZMM1");
        if actual != expected {
            wrong.push(format!("{name}: {actual:02x?}, expected {expected:02x?}"));
        }
    }
    // {evex} vmovsd xmm1, xmm2, xmm0 by the store opcode (0x11) writes xmm1,
    // the r/m register, not xmm0.
    let mut emu = machine(&[0x62, 0xf1, 0xef, 0x08, 0x11, 0xc1]);
    write_reg(&mut emu, "ZMM0", &source());
    write_reg(&mut emu, "ZMM1", &old);
    write_reg(&mut emu, "ZMM2", &[0x22; 64]);
    match emu.run() {
        Ok(()) => {
            let mut expected = [0u8; 64];
            expected[..8].copy_from_slice(&source()[..8]);
            expected[8..16].copy_from_slice(&[0x22; 8]);
            if read_reg(&mut emu, "ZMM1") != expected || read_reg(&mut emu, "ZMM0") != source() {
                wrong.push(format!(
                    "vmovsd xmm1, xmm2, xmm0 (0x11): xmm1 {:02x?}, xmm0 {:02x?}",
                    &read_reg(&mut emu, "ZMM1")[..16],
                    &read_reg(&mut emu, "ZMM0")[..16]
                ));
            }
        }
        Err(error) => wrong.push(format!("vmovsd xmm1, xmm2, xmm0 (0x11): {error:#}")),
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

/// `{z}` zeroes a disabled scalar; merging keeps the old one. Either way the
/// rest of the XMM register is the first source's and the bits above are zero.
#[test]
fn a_masked_scalar_square_root_zeroes_or_merges() {
    let old = [0x55u8; 64];
    let first = [0x22u8; 64];
    // name, code, bytes of the element, zeroing.
    let cases: &[(&str, &[u8], usize, bool)] = &[
        (
            "vsqrtsd xmm1{k1}{z}, xmm2, xmm0",
            &[0x62, 0xf1, 0xef, 0x89, 0x51, 0xc8],
            8,
            true,
        ),
        (
            "vsqrtss xmm1{k1}{z}, xmm2, xmm0",
            &[0x62, 0xf1, 0x6e, 0x89, 0x51, 0xc8],
            4,
            true,
        ),
        (
            "vsqrtsh xmm1{k1}{z}, xmm2, xmm0",
            &[0x62, 0xf5, 0x6e, 0x89, 0x51, 0xc8],
            2,
            true,
        ),
        (
            "vsqrtsd xmm1{k1}, xmm2, xmm0",
            &[0x62, 0xf1, 0xef, 0x09, 0x51, 0xc8],
            8,
            false,
        ),
    ];
    let mut wrong = Vec::new();
    for &(name, code, element, zeroing) in cases {
        let mut emu = machine(code);
        emu.write_register_u64("K1", 0).unwrap();
        write_reg(&mut emu, "ZMM0", &source());
        write_reg(&mut emu, "ZMM1", &old);
        write_reg(&mut emu, "ZMM2", &first);
        if let Err(error) = emu.run() {
            wrong.push(format!("{name}: {error:#}"));
            continue;
        }
        let mut expected = [0u8; 64];
        expected[..16].copy_from_slice(&first[..16]);
        if zeroing {
            expected[..element].fill(0);
        } else {
            expected[..element].copy_from_slice(&old[..element]);
        }
        let actual = read_reg(&mut emu, "ZMM1");
        if actual != expected {
            wrong.push(format!("{name}: {actual:02x?}, expected {expected:02x?}"));
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}
