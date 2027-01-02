//! Ground truth on a position-independent image. The machine and a decompiled
//! tree have to name the same addresses, so the harness maps a zero-based
//! `ET_DYN` image at its link-time addresses (#3172). A caller that runs only
//! the machine asks for a process's placement instead (#2952).

use fission_dir::report::VerifyOutcome;
use fission_dir::{
    CallOutcome, CallStub, DEFAULT_SEED, EmulatorHarness, Grounding, InitialState, RunPlan,
    StubbedEnd, call_sites, check_ground_truth_report, decompile_one,
};
use fission_emulator::os::linux::image_info::{DEFAULT_PIE_BASE_64, PiePlacement};
use fission_loader::loader::{FunctionInfo, LoadedBinary};
use fission_static::analysis::decomp::facts::FactStore;

const CODE: u64 = 0x1000;
const GLOBAL: u64 = 0x2000;
const RUNS: usize = 8;

/// `long *f(void) { return &g; }`: `lea rax, [rip+g]; ret`, with `g` at
/// [`GLOBAL`].
const RETURN_ADDRESS_OF_G: &[u8] = &[0x48, 0x8d, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xc3];

/// `long f(void) { return big[0x8001]; }`: `mov rax, [rip+...]; ret`, reading
/// 0x42010, eight bytes past the 256 KiB of `.bss` (from [`GLOBAL`] + 8) that
/// the harness fills with a run's own bytes.
const READ_PAST_THE_SEEDING_CAP: &[u8] = &[0x48, 0x8b, 0x05, 0x09, 0x10, 0x04, 0x00, 0xc3];
const BIG_BSS: u64 = 256 * 1024 + 0x1000;

/// An x86-64 PIE linked at 0 with one function, `code` at [`CODE`], an
/// initialized word at [`GLOBAL`] and `bss` zero bytes after it.
fn pie(code: &[u8], bss: u64) -> LoadedBinary {
    let names: &[u8] = b"\0.text\0.data\0.bss\0.shstrtab\0";
    let names_off = GLOBAL + 8;
    let sections_off = (names_off + names.len() as u64 + 7) & !7;
    let mut image = vec![0u8; sections_off as usize + 5 * 64];
    let mut put = |offset: u64, bytes: &[u8]| {
        let offset = offset as usize;
        image[offset..offset + bytes.len()].copy_from_slice(bytes);
    };

    // ELF64 little-endian header.
    put(0, b"\x7fELF\x02\x01\x01");
    put(16, &3u16.to_le_bytes()); // ET_DYN
    put(18, &62u16.to_le_bytes()); // EM_X86_64
    put(20, &1u32.to_le_bytes());
    put(24, &CODE.to_le_bytes()); // e_entry
    put(32, &64u64.to_le_bytes()); // e_phoff
    put(40, &sections_off.to_le_bytes()); // e_shoff
    put(52, &64u16.to_le_bytes()); // e_ehsize
    put(54, &56u16.to_le_bytes()); // e_phentsize
    put(56, &2u16.to_le_bytes()); // e_phnum
    put(58, &64u16.to_le_bytes()); // e_shentsize
    put(60, &5u16.to_le_bytes()); // e_shnum
    put(62, &4u16.to_le_bytes()); // e_shstrndx

    // PT_LOAD: the header and the code (R X), then the data (R W).
    let text = CODE + code.len() as u64;
    for (index, (flags, address, in_file, in_memory)) in
        [(5u32, 0u64, text, text), (6u32, GLOBAL, 8, 8 + bss)]
            .into_iter()
            .enumerate()
    {
        let at = 64 + index as u64 * 56;
        put(at, &1u32.to_le_bytes()); // PT_LOAD
        put(at + 4, &flags.to_le_bytes());
        put(at + 8, &address.to_le_bytes()); // p_offset
        put(at + 16, &address.to_le_bytes()); // p_vaddr
        put(at + 24, &address.to_le_bytes()); // p_paddr
        put(at + 32, &in_file.to_le_bytes()); // p_filesz
        put(at + 40, &in_memory.to_le_bytes()); // p_memsz
        put(at + 48, &0x1000u64.to_le_bytes()); // p_align
    }

    put(CODE, code);
    put(names_off, names);
    // (name, type, flags, address, offset, size) of `.text`, `.data`, `.bss`
    // (`SHT_NOBITS`) and `.shstrtab`; section 0 stays null.
    for (index, (name, kind, flags, address, offset, size)) in [
        (1u32, 1u32, 6u64, CODE, CODE, code.len() as u64),
        (7, 1, 3, GLOBAL, GLOBAL, 8),
        (13, 8, 3, GLOBAL + 8, GLOBAL + 8, bss),
        (18, 3, 0, 0, names_off, names.len() as u64),
    ]
    .into_iter()
    .enumerate()
    {
        let at = sections_off + (index as u64 + 1) * 64;
        put(at, &name.to_le_bytes());
        put(at + 4, &kind.to_le_bytes());
        put(at + 8, &flags.to_le_bytes());
        put(at + 16, &address.to_le_bytes());
        put(at + 24, &offset.to_le_bytes());
        put(at + 32, &size.to_le_bytes());
    }

    let binary = LoadedBinary::from_bytes(image, "f.pie".into()).expect("load the PIE");
    assert_eq!(binary.inner().image_base, 0, "a zero-based PIE");
    binary
}

/// What `f` returns on the machine.
fn returned(harness: &mut EmulatorHarness) -> u64 {
    match harness.call(CODE, &[]).expect("call") {
        CallOutcome::Returned(value) => value,
        other => panic!("f did not return: {other:?}"),
    }
}

/// The harness `verify` builds.
fn verify_harness(binary: &LoadedBinary) -> EmulatorHarness {
    EmulatorHarness::from_binary(binary.clone(), Some(10_000)).expect("harness")
}

/// The harness `call` builds.
fn process_harness(binary: &LoadedBinary) -> EmulatorHarness {
    EmulatorHarness::from_binary_with_placement(binary.clone(), Some(10_000), PiePlacement::Process)
        .expect("harness")
}

/// Ground truth of the function at [`CODE`] on `harness`.
fn ground_truth(binary: &LoadedBinary, harness: &mut EmulatorHarness) -> VerifyOutcome {
    let facts = FactStore::from_binary(binary);
    let func = FunctionInfo {
        name: "f".to_string(),
        address: CODE,
        ..Default::default()
    };
    let pair = decompile_one(binary, &facts, &func).expect("decompile");
    let grounding = Grounding::for_function(binary, CODE, &pair);

    check_ground_truth_report(
        harness,
        CODE,
        &pair.prehir,
        &pair.hir,
        &RunPlan {
            runs: RUNS,
            ..RunPlan::default()
        },
        &grounding,
    )
    .outcome
}

fn assert_past_the_seeding_cap(outcome: VerifyOutcome) {
    assert!(
        matches!(&outcome, VerifyOutcome::Inconclusive { reason } if reason.contains("seeding cap")),
        "{outcome:?}"
    );
}

/// The tree returns the link-time address, so the machine must too: at a
/// load base they differ by that base and nothing else.
#[test]
fn a_returned_global_address_agrees_with_the_tree() {
    let binary = pie(RETURN_ADDRESS_OF_G, 0);
    let mut harness = verify_harness(&binary);
    let outcome = ground_truth(&binary, &mut harness);

    assert!(
        matches!(outcome, VerifyOutcome::Equivalent { checked } if checked == RUNS),
        "{outcome:?}"
    );
    assert_eq!(returned(&mut harness), GLOBAL);
}

/// Bytes past the cap stay zero in every run, so agreement on a value read
/// from them decides nothing (#3009). The harness finds such a read by
/// address.
#[test]
fn a_read_past_the_seeding_cap_of_a_pie_is_not_agreement() {
    let binary = pie(READ_PAST_THE_SEEDING_CAP, BIG_BSS);

    assert_past_the_seeding_cap(ground_truth(&binary, &mut verify_harness(&binary)));
}

/// The ranges the harness watches move with the image.
#[test]
fn a_read_past_the_seeding_cap_is_seen_at_a_process_placement() {
    let binary = pie(READ_PAST_THE_SEEDING_CAP, BIG_BSS);

    assert_past_the_seeding_cap(ground_truth(&binary, &mut process_harness(&binary)));
}

/// What `call` asks for: the same image where a process would have it.
#[test]
fn a_process_placement_moves_a_pie_off_address_zero() {
    let mut harness = process_harness(&pie(RETURN_ADDRESS_OF_G, 0));

    assert_eq!(returned(&mut harness), DEFAULT_PIE_BASE_64 + GLOBAL);
}

#[test]
fn verify_keeps_the_pie_header_out_of_page_zero() {
    // mov rax, [8]; ret
    let binary = pie(&[0x48, 0x8b, 0x04, 0x25, 8, 0, 0, 0, 0xc3], 0);
    let mut harness = verify_harness(&binary);
    let state = InitialState::new(DEFAULT_SEED, 1);
    let expected = u64::from_le_bytes(std::array::from_fn(|i| state.memory_byte(8 + i as u64)));
    assert_ne!(expected, 0, "the ELF header has zeros at offsets 8..16");

    let flow = call_sites(&binary, CODE).expect("decode");
    harness.begin_run(CODE, &[], &state).expect("prepare");
    let run = harness
        .run_prepared(&flow, &CallStub::returning(&|_| 0))
        .expect("run");
    assert!(
        matches!(run.end, StubbedEnd::Returned(value) if value == expected),
        "{:?}",
        run.end
    );
    assert_eq!(harness.baseline_byte(8), None);
}
