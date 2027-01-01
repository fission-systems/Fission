mod fallthrough_exit;
mod llvm_only_arches;
mod register_snapshot;
mod return_thunk;
mod upward_stack;

use super::{
    CallOutcome, EmulatorHarness, EscapedFramePointer, FrameExclusionJustification,
    FrameExclusionSpec, MAX_AUDIT_SAMPLES, ObservedCall, SENTINEL_RET, call_frame_sp,
    collect_escaped_frame_pointers, encode_word, justify_frame_exclusion, link_reg_call_frame_sp,
    read_pointer, read_written_spans,
};
use fission_emulator::arch::Endianness;
use fission_emulator::os::vfs::HostFiles;
use std::collections::BTreeMap;

/// Where the callee finds stack argument `n`, as `call` writes it:
/// `new_sp + stack_arg_offset(n)` with `stack_arg_offset(n) = ptr + shadow
/// + n * ptr` (SysV/cdecl have `shadow == 0`, Win64 has 32).
fn arg_slot(new_sp: u64, ptr: u64, shadow: u64, n: u64) -> u64 {
    new_sp + ptr + shadow + n * ptr
}

/// A run of written bytes that crosses into a page the guest cannot read
/// must still report the bytes on the readable side: the span is split at
/// the page boundary so one unreadable page does not drop its neighbour.
#[test]
fn written_span_crossing_into_an_unreadable_page_keeps_the_readable_part() {
    use fission_emulator::pcode::page_map::prot;
    use fission_emulator::pcode::state::MachineState;
    use std::collections::BTreeSet;

    let mut state = MachineState::new();
    let ram = state.ram_space();
    state.page_map.map_region(0x10000, 0x1000, prot::RW, true);
    state
        .write_space(ram, 0x10ff8, &[0xaa; 8])
        .expect("write the mapped page");
    state.enforce_page_faults = true;

    let written: BTreeSet<u64> = (0x10ff8..0x11008).collect();
    let (all, observable) = read_written_spans(&mut state, ram, &written, &written);
    let readable: Vec<u64> = (0x10ff8..0x11000).collect();
    assert_eq!(all.keys().copied().collect::<Vec<_>>(), readable);
    assert_eq!(observable.len(), readable.len());
    assert!(all.values().all(|b| *b == 0xaa));
}

/// A static executable's startup code fills each IFUNC's GOT slot from an
/// `IRELATIVE` relocation. A call skips startup, so the harness does it.
#[test]
fn a_call_reaches_an_ifunc_through_its_irelative_slot() {
    // 0x1000: jmp qword ptr [rip+0xffa]  -> slot at 0x2000   (PLT entry)
    // 0x1010: lea rax, [rip+0x9]; ret    -> 0x1020           (resolver)
    // 0x1020: mov eax, 5; ret                                (chosen function)
    let mut code = vec![0u8; 0x1008];
    code[..6].copy_from_slice(&[0xff, 0x25, 0xfa, 0x0f, 0x00, 0x00]);
    code[0x10..0x18].copy_from_slice(&[0x48, 0x8d, 0x05, 0x09, 0x00, 0x00, 0x00, 0xc3]);
    code[0x20..0x26].copy_from_slice(&[0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3]);
    // The slot points back at the PLT entry, as an unfilled one does.
    code[0x1000..].copy_from_slice(&0x1000u64.to_le_bytes());
    let section = |name: &str, at: u64, offset: u64, size: u64, executable: bool| {
        fission_loader::loader::SectionInfo {
            name: name.into(),
            virtual_address: at,
            virtual_size: size,
            file_offset: offset,
            file_size: size,
            is_executable: executable,
            is_readable: true,
            is_writable: !executable,
        }
    };
    let binary = fission_loader::loader::LoadedBinaryBuilder::new(
        "static.bin".into(),
        fission_loader::loader::DataBuffer::Heap(code),
    )
    .format("ELF64")
    .is_64bit(true)
    .image_base(0x1000)
    .entry_point(0x1000)
    .add_section(section(".text", 0x1000, 0, 0x1000, true))
    .add_section(section(".got.plt", 0x2000, 0x1000, 8, false))
    .add_relocations([fission_loader::loader::RelocationEntry {
        address: 0x2000,
        r_type: 37, // R_X86_64_IRELATIVE
        size: 8,
        addend: 0x1010,
        symbol_name: None,
        symbol_address: None,
    }])
    .load_spec(fission_core::architecture::BinaryLoadSpec::new(
        "ELF64",
        0x1000,
        "x86:LE:64:default",
        "gcc",
        "test",
    ))
    .build()
    .expect("build static x86-64 binary");
    let mut harness = EmulatorHarness::from_binary(binary, Some(256)).expect("harness");
    let outcome = harness.call(0x1000, &[]).expect("call");
    assert!(matches!(outcome, CallOutcome::Returned(5)), "{outcome:?}");
}

#[test]
fn stack_arguments_live_below_the_baseline_sp() {
    for (ptr, shadow) in [(8u64, 0u64), (8, 32), (4, 0)] {
        for stack_args in [0u64, 1, 2, 5, 9] {
            let sp = 0x7fff_ffff_e000u64;
            let new_sp = call_frame_sp(sp, ptr, shadow, stack_args);
            for n in 0..stack_args {
                let slot = arg_slot(new_sp, ptr, shadow, n);
                assert!(
                    slot + ptr <= sp,
                    "ptr {ptr} shadow {shadow}: argument {n} of {stack_args} at {slot:#x} reaches the baseline sp {sp:#x}"
                );
            }
        }
    }
}

#[test]
fn the_entry_stack_pointer_keeps_its_abi_alignment() {
    // At function entry (return address just pushed) `sp + ptr` is 16-byte
    // aligned on SysV and Win64, whatever the number of stack arguments.
    for (ptr, shadow) in [(8u64, 0u64), (8, 32)] {
        for stack_args in 0..12u64 {
            let new_sp = call_frame_sp(0x7fff_ffff_e000, ptr, shadow, stack_args);
            assert_eq!(
                (new_sp + ptr) % 16,
                0,
                "ptr {ptr} shadow {shadow} stack_args {stack_args}"
            );
        }
    }
}

#[test]
fn a_call_without_stack_arguments_is_unchanged() {
    assert_eq!(call_frame_sp(0x1000, 8, 0, 0), 0x1000 - 8);
    assert_eq!(call_frame_sp(0x1000, 8, 32, 0), 0x1000 - 8 - 32);
}

#[test]
fn link_register_stack_args_reserve_aligned_frame_below_baseline_sp() {
    let sp = 0x7fff_ffff_e000u64;
    for (ptr, base) in [(8u64, 0u64), (4, 0), (4, 0x10), (4, 0x08)] {
        for stack_args in 1..=6u64 {
            let new_sp = link_reg_call_frame_sp(sp, ptr, base, stack_args);
            assert_eq!(new_sp % 16, 0);
            for n in 0..stack_args {
                let slot = new_sp + base + n * ptr;
                assert!(
                    slot + ptr <= sp,
                    "ptr={ptr} base={base:#x} arg {n}: {slot:#x} reaches {sp:#x}"
                );
            }
        }
    }
}

#[test]
fn encode_word_respects_endianness_and_pointer_width() {
    assert_eq!(
        encode_word(0x1234_5678, 4, Endianness::Little),
        vec![0x78, 0x56, 0x34, 0x12]
    );
    assert_eq!(
        encode_word(0x1234_5678, 4, Endianness::Big),
        vec![0x12, 0x34, 0x56, 0x78]
    );
    assert_eq!(
        encode_word(0x0102_0304_0506_0708, 8, Endianness::Big),
        vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
    );
}

/// The time-stamp counter is the emulator's own state, not the machine
/// state's: `rdtsc` reads `instructions * 4 + reads so far`. Each call
/// starts from the baseline, so two calls of `rdtsc; ret` return the
/// same count; a read count kept from the first call made the second
/// one return one more.
#[test]
fn a_call_does_not_see_the_time_stamp_reads_of_the_call_before() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/ground_truth_fixture.elf"
    );
    let mut harness = EmulatorHarness::build(std::path::Path::new(path), Some(1000))
        .expect("build harness from fixture");
    // sum_bytes, rewritten in the baseline as `rdtsc; ret` (its page
    // made writable for the patch, then read/execute again).
    use fission_emulator::pcode::page_map::prot;
    let function = 0x201470;
    let page = function & !0xfff;
    let map = &mut harness.baseline_state.page_map;
    map.mprotect(page, 0x1000, prot::READ | prot::WRITE | prot::EXEC);
    harness
        .write_baseline(function, &[0x0f, 0x31, 0xc3])
        .expect("patch the baseline");
    let map = &mut harness.baseline_state.page_map;
    map.mprotect(page, 0x1000, prot::READ | prot::EXEC);
    let first = harness.call(function, &[]).expect("first call");
    let second = harness.call(function, &[]).expect("second call");
    let (CallOutcome::Returned(first), CallOutcome::Returned(second)) = (&first, &second) else {
        panic!("both calls return: {first:?}, {second:?}");
    };
    assert_eq!(first, second);
}

#[test]
fn install_scratch_expands_or_rewrites_when_buffer_grows() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/win_x64_write.exe"
    );
    let mut harness = EmulatorHarness::build(std::path::Path::new(path), Some(1000))
        .expect("build harness from fixture");
    let small = vec![0xAAu8; 128];
    let addr_small = harness.install_scratch(&small).expect("install 128B");
    assert_eq!(harness.baseline_byte(addr_small + 127), Some(0xAA));

    let large = vec![0x55u8; 512];
    let addr_large = harness.install_scratch(&large).expect("install 512B");
    assert_eq!(harness.baseline_byte(addr_large + 511), Some(0x55));
}

#[test]
fn frame_exclusion_spec_respects_abi_boundaries_and_aliases() {
    let entry_sp = 0x7fff_0000_u64;
    // SysV64: 8B return address at [entry_sp..entry_sp+8), 0 shadow space,
    // arg6 at [entry_sp+8..entry_sp+16).
    let sysv = FrameExclusionSpec::from_abi(entry_sp, 8, false, 8, 6, &[1, 2, 3, 4, 5, 6, 7]);
    assert!(sysv.is_excluded(entry_sp - 4));
    assert!(!sysv.is_excluded(entry_sp));
    assert!(!sysv.is_excluded(entry_sp + 4));
    assert!(!sysv.is_excluded(entry_sp + 8));
    assert!(!sysv.is_excluded(entry_sp + 16));
    assert!(sysv.is_caller_stack(entry_sp + 16));
    assert!(sysv.is_caller_stack(entry_sp));

    // Win64: 8B return address at [entry_sp..entry_sp+8), 32B shadow space at
    // [entry_sp+8..entry_sp+0x28), stack arg at [entry_sp+0x28..entry_sp+0x30).
    let win64 = FrameExclusionSpec::from_abi(entry_sp, 8, false, 0x28, 4, &[1, 2, 3, 4, 5]);
    assert!(win64.is_excluded(entry_sp - 16));
    assert!(!win64.is_excluded(entry_sp));
    assert!(win64.is_excluded(entry_sp + 8));
    assert!(win64.is_excluded(entry_sp + 0x20));
    assert!(!win64.is_excluded(entry_sp + 0x28));
    assert!(!win64.is_caller_stack(entry_sp + 8));
    assert!(win64.is_caller_stack(entry_sp + 0x28));

    // An input pointer into the private frame is recorded, not given a
    // guessed observable window: the ground-truth check bounds it by a
    // known object or reports it unbounded.
    let alias_ptr = entry_sp - 0x200;
    let aliased = FrameExclusionSpec::from_abi(entry_sp, 8, false, 8, 6, &[7, alias_ptr]);
    assert!(aliased.in_private_frame(alias_ptr));
    assert_eq!(aliased.aliased_inputs, vec![(1, alias_ptr)]);
    assert!(aliased.is_excluded(alias_ptr + 0x100));
    assert!(aliased.is_excluded(entry_sp - 4));
}

fn sysv_spec() -> FrameExclusionSpec {
    FrameExclusionSpec::from_abi(0x7fff_0000, 8, false, 8, 6, &[])
}

#[test]
fn escape_collection_is_not_truncated_by_the_audit_sample_cap() {
    let spec = sysv_spec();
    let frame_ptr = spec.entry_sp - 0x80;
    let calls: Vec<ObservedCall> = (0..(MAX_AUDIT_SAMPLES as u64 + 4))
        .map(|n| ObservedCall {
            site: 0x1000 + n,
            args: vec![frame_ptr],
        })
        .collect();
    let global = 0x60_0000_u64;
    let writes: BTreeMap<u64, u8> = frame_ptr
        .to_le_bytes()
        .iter()
        .enumerate()
        .map(|(i, b)| (global + i as u64, *b))
        .collect();
    let escaped =
        collect_escaped_frame_pointers(None, &calls, &writes, &spec, 8, Endianness::Little);
    assert_eq!(
        escaped
            .iter()
            .filter(|e| matches!(e, EscapedFramePointer::PassedToCall { .. }))
            .count(),
        calls.len()
    );
    assert!(escaped.contains(&EscapedFramePointer::StoredExternally {
        at: global,
        target: frame_ptr
    }));
    assert!(matches!(
        justify_frame_exclusion(&escaped, Some(0), &[]),
        FrameExclusionJustification::Unjustified { .. }
    ));
}

#[test]
fn callee_and_input_escapes_require_object_bounds() {
    let spec = FrameExclusionSpec::from_abi(0x7fff_0000, 8, false, 8, 6, &[0x7fff_0000 - 0x40]);
    let calls = vec![ObservedCall {
        site: 0x1000,
        args: vec![0x7fff_0000 - 0x80],
    }];
    let escaped = collect_escaped_frame_pointers(
        Some(1),
        &calls,
        &BTreeMap::new(),
        &spec,
        8,
        Endianness::Little,
    );
    assert_eq!(escaped.len(), 2);
    assert_eq!(
        justify_frame_exclusion(&escaped, Some(0), &[]),
        FrameExclusionJustification::RequiresObjectBounds { count: 2 }
    );
    assert_eq!(
        justify_frame_exclusion(&[], Some(0), &[]),
        FrameExclusionJustification::JustifiedPrivateFrame
    );
    assert!(matches!(
        justify_frame_exclusion(&[], Some(8), &[]),
        FrameExclusionJustification::Unjustified { .. }
    ));
}

#[test]
fn read_pointer_needs_every_byte_and_respects_width() {
    let bytes: BTreeMap<u64, u8> = (0..8u64).map(|i| (0x100 + i, i as u8 + 1)).collect();
    assert_eq!(
        read_pointer(&bytes, 0x100, 8, Endianness::Little),
        Some(0x0807_0605_0403_0201)
    );
    assert_eq!(
        read_pointer(&bytes, 0x100, 4, Endianness::Big),
        Some(0x0102_0304)
    );
    assert_eq!(read_pointer(&bytes, 0x101, 8, Endianness::Little), None);
    assert_eq!(read_pointer(&bytes, 0x100, 2, Endianness::Little), None);
}

#[test]
fn repeated_call_stubbed_reuses_hot_block_cache() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-emulator/fixtures/win_x64_write.exe"
    );
    let binary = fission_loader::loader::LoadedBinary::from_file(std::path::Path::new(path))
        .expect("load win_x64_write");
    let entry = binary.entry_point;
    let flow = crate::call_sites(&binary, entry).expect("decode entry call_sites");
    let mut harness =
        EmulatorHarness::build(std::path::Path::new(path), Some(20_000)).expect("build harness");

    let _ = harness
        .call_stubbed(entry, &[], &flow, &|_| 0)
        .expect("first call_stubbed");
    let hits_before = harness.emu.metrics.tbs_cache_hits;

    let _ = harness
        .call_stubbed(entry, &[], &flow, &|_| 0)
        .expect("second call_stubbed");
    assert!(
        harness.emu.metrics.tbs_cache_hits > hits_before,
        "expected block cache hits to increase across unchanged-flow calls (before={hits_before}, after={})",
        harness.emu.metrics.tbs_cache_hits
    );
}

#[test]
fn nonreturning_exit_in_musl_fixture_halts_before_stray_runaway() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fission-causal/fixtures/x64_xor_gate_o2.elf"
    );
    let binary = fission_loader::loader::LoadedBinary::from_file(std::path::Path::new(path))
        .expect("load x64_xor_gate_o2");
    let exit_addr = binary
        .functions
        .iter()
        .find(|f| f.name == "exit")
        .expect("exit function in fixture")
        .address;
    let flow = crate::call_sites(&binary, exit_addr).expect("decode exit call_sites");
    let mut harness =
        EmulatorHarness::build(std::path::Path::new(path), Some(200_000)).expect("build harness");
    let state = crate::initial_state::InitialState::new(crate::initial_state::DEFAULT_SEED, 1);
    harness
        .begin_run(exit_addr, &[0], &state)
        .expect("begin_run on exit");

    let run = harness
        .run_prepared(&flow, &super::CallStub::returning(&|_| 0))
        .expect("run_prepared on exit");
    assert!(
        matches!(
            run.end,
            super::StubbedEnd::LeftDecodedCode(_) | super::StubbedEnd::NoReturnCall(_)
        ),
        "expected exit to halt on no-return or leaving decoded code, got {:?}",
        run.end
    );
    assert!(
        harness.emu.inst_count < 1000,
        "expected exit to stop immediately without stray execution, executed {} instructions",
        harness.emu.inst_count
    );
}

fn tiny_elf_harness() -> EmulatorHarness {
    let mut elf32 = vec![0u8; 84 + 20];
    elf32[0..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    elf32[16..18].copy_from_slice(&2u16.to_be_bytes());
    elf32[18..20].copy_from_slice(&189u16.to_be_bytes());
    elf32[20..24].copy_from_slice(&1u32.to_be_bytes());
    elf32[24..28].copy_from_slice(&0x0040_0054u32.to_be_bytes());
    elf32[28..32].copy_from_slice(&52u32.to_be_bytes());
    elf32[40..42].copy_from_slice(&52u16.to_be_bytes());
    elf32[42..44].copy_from_slice(&32u16.to_be_bytes());
    elf32[44..46].copy_from_slice(&1u16.to_be_bytes());
    elf32[52..56].copy_from_slice(&1u32.to_be_bytes());
    elf32[60..64].copy_from_slice(&0x0040_0000u32.to_be_bytes());
    elf32[64..68].copy_from_slice(&0x0040_0000u32.to_be_bytes());
    elf32[68..72].copy_from_slice(&(84u32 + 20).to_be_bytes());
    elf32[72..76].copy_from_slice(&(84u32 + 20).to_be_bytes());
    elf32[76..80].copy_from_slice(&7u32.to_be_bytes());
    elf32[80..84].copy_from_slice(&0x1000u32.to_be_bytes());
    elf32[84..].copy_from_slice(&[
        0x30, 0x60, 0x12, 0x34, 0x30, 0x80, 0xff, 0xf9, 0x00, 0xa3, 0x20, 0x00, 0xb6, 0x0f, 0x00,
        0x08, 0x80, 0x00, 0x00, 0x00,
    ]);
    let binary =
        fission_loader::loader::LoadedBinary::from_bytes(elf32, "microblaze_be.elf".into())
            .expect("load ELF32");
    EmulatorHarness::from_binary(binary, Some(128)).expect("from_binary ELF32")
}

fn host_secret(tag: &str) -> (std::path::PathBuf, String) {
    let dir = std::env::temp_dir().join(format!("fission_harness_{tag}_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("secret.txt");
    std::fs::write(&file, b"TOPSECRET").unwrap();
    let name = file.to_str().unwrap().to_string();
    (dir, name)
}

/// A harness (what `verify`'s ground-truth tier runs on) starts with no
/// host-file access, and keeps none across the per-call restore.
#[test]
fn a_fresh_harness_denies_host_files_across_the_call_restore() {
    let (dir, name) = host_secret("fresh");
    let mut harness = tiny_elf_harness();
    assert_eq!(harness.host_files(), HostFiles::Deny);
    assert!(!harness.guest_path_known(&name));
    harness.restore_process_baseline_for_test();
    assert_eq!(harness.host_files(), HostFiles::Deny);
    assert!(!harness.guest_path_known(&name));
    std::fs::remove_dir_all(&dir).ok();
}

/// `set_host_files` reaches the stored baseline too, so the policy holds
/// through the restore `call` does, in both directions.
#[test]
fn set_host_files_survives_the_baseline_restore_both_ways() {
    let (dir, name) = host_secret("both");
    let mut harness = tiny_elf_harness();
    harness.set_host_files(HostFiles::Allow);
    harness.restore_process_baseline_for_test();
    assert!(harness.guest_path_known(&name));
    harness.set_host_files(HostFiles::Deny);
    // Dirty the live policy as a hostile restore would, then restore.
    harness.restore_process_baseline_for_test();
    assert_eq!(harness.baseline_process.vfs.host_files, HostFiles::Deny);
    assert!(!harness.guest_path_known(&name));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn elf32_promoted_architectures_build_emulator_harness() {
    let mut elf32 = vec![0u8; 84 + 20];
    elf32[0..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    elf32[16..18].copy_from_slice(&2u16.to_be_bytes()); // ET_EXEC
    elf32[18..20].copy_from_slice(&189u16.to_be_bytes()); // EM_MICROBLAZE
    elf32[20..24].copy_from_slice(&1u32.to_be_bytes());
    elf32[24..28].copy_from_slice(&0x0040_0054u32.to_be_bytes());
    elf32[28..32].copy_from_slice(&52u32.to_be_bytes());
    elf32[40..42].copy_from_slice(&52u16.to_be_bytes());
    elf32[42..44].copy_from_slice(&32u16.to_be_bytes());
    elf32[44..46].copy_from_slice(&1u16.to_be_bytes());
    // PT_LOAD
    elf32[52..56].copy_from_slice(&1u32.to_be_bytes());
    elf32[60..64].copy_from_slice(&0x0040_0000u32.to_be_bytes());
    elf32[64..68].copy_from_slice(&0x0040_0000u32.to_be_bytes());
    elf32[68..72].copy_from_slice(&(84u32 + 20).to_be_bytes());
    elf32[72..76].copy_from_slice(&(84u32 + 20).to_be_bytes());
    elf32[76..80].copy_from_slice(&7u32.to_be_bytes());
    elf32[80..84].copy_from_slice(&0x1000u32.to_be_bytes());
    elf32[84..].copy_from_slice(&[
        0x30, 0x60, 0x12, 0x34, 0x30, 0x80, 0xff, 0xf9, 0x00, 0xa3, 0x20, 0x00, 0xb6, 0x0f, 0x00,
        0x08, 0x80, 0x00, 0x00, 0x00,
    ]);

    let binary =
        fission_loader::loader::LoadedBinary::from_bytes(elf32, "microblaze_be.elf".into())
            .expect("load ELF32");
    assert!(matches!(binary.format.as_str(), "ELF" | "ELF32"));
    let mut harness = EmulatorHarness::from_binary(binary, Some(128)).expect("from_binary ELF32");
    // The call the verifier makes: the callee's `rtsd r15, 8` must reach
    // the sentinel return address.
    harness
        .setup_call(0x0040_0054, &[])
        .expect("set up the call");
    let outcome = harness.emu.run_until_pc(SENTINEL_RET).expect("run ELF32");
    assert!(
        matches!(outcome, fission_emulator::core::RunOutcome::Returned),
        "{outcome:?}"
    );
    assert_eq!(harness.emu.read_register_u64("r5").unwrap(), 0x122d);
}

/// A call's delay-slot instruction runs before the stub reads arguments:
/// clang puts argument setup in the MIPS `jal` delay slot (`li a0, 7`), and
/// the stub at the call site would otherwise see the caller's old `a0`.
#[test]
fn stubbed_call_executes_its_delay_slot_before_reading_arguments() {
    // 0x1000: jal 0x2000
    // 0x1004: addiu a0, zero, 7   (delay slot)
    // 0x1008: jr ra
    // 0x100c: nop                 (delay slot)
    let code: Vec<u8> = [0x0c00_0800u32, 0x2404_0007, 0x03e0_0008, 0]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let binary = fission_loader::loader::LoadedBinaryBuilder::new(
        "raw.bin".into(),
        fission_loader::loader::DataBuffer::Heap(code.clone()),
    )
    .format("Raw Binary")
    .is_64bit(false)
    .image_base(0x1000)
    .entry_point(0x1000)
    .add_section(fission_loader::loader::SectionInfo {
        name: ".text".into(),
        virtual_address: 0x1000,
        virtual_size: 0x1000,
        file_offset: 0,
        file_size: code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .arch_spec("MIPS:LE:32:default")
    .build()
    .expect("build raw MIPS binary");
    let flow = crate::call_sites(&binary, 0x1000).expect("decode MIPS call_sites");
    assert_eq!(flow.delay_slots.get(&0x1000), Some(&(0x1004, 0x1008)));
    let mut harness = EmulatorHarness::from_binary(binary, Some(256)).expect("harness");
    let run = harness
        .call_stubbed(0x1000, &[1], &flow, &|_| 0x2a)
        .expect("call_stubbed");
    assert_eq!(
        run.calls.first().map(|call| call.args[0]),
        Some(7),
        "stub must observe a0 after the jal delay-slot addiu: {:?} (flow delay slots {:?})",
        run.calls,
        flow.delay_slots
    );
}

#[test]
fn zero_init_ranges_tracks_bytes_past_seeding_cap_as_unseeded() {
    use super::{MAX_SEEDED_ZERO_INIT_BYTES, zero_init_ranges};
    use fission_loader::loader::types::SectionInfo;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

    let bss_start = 0x20_0000u64;
    let bss_size = MAX_SEEDED_ZERO_INIT_BYTES + 0x1000;
    let binary = LoadedBinaryBuilder::new("large_bss".into(), DataBuffer::Heap(vec![0; 16]))
        .add_section(SectionInfo {
            name: ".bss".into(),
            virtual_address: bss_start,
            virtual_size: bss_size,
            file_offset: 0,
            file_size: 0,
            is_executable: false,
            is_readable: true,
            is_writable: true,
        })
        .build()
        .expect("build binary");

    let (seeded, unseeded) = zero_init_ranges(&binary);
    assert_eq!(
        seeded,
        vec![bss_start..bss_start + MAX_SEEDED_ZERO_INIT_BYTES]
    );
    assert_eq!(
        unseeded,
        vec![bss_start + MAX_SEEDED_ZERO_INIT_BYTES..bss_start + bss_size]
    );
}

/// `verify` and `call` give each argument one pointer-sized slot. On these parts
/// the compilers do not, so a function was compared on arguments it was never
/// passed: HC08's `a - 7` was reported as diverged.
#[test]
fn a_convention_whose_call_frame_is_not_modelled_is_refused() {
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    for language in [
        "STM8:BE:16:default",
        "HC08:BE:16:default",
        "8051:BE:16:default",
        "6502:LE:16:default",
    ] {
        let binary = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(vec![0; 4]))
            .format("Raw Binary")
            .is_64bit(false)
            .image_base(0x8000)
            .entry_point(0x8000)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x8000,
                virtual_size: 4,
                file_offset: 0,
                file_size: 4,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .arch_spec(language)
            .build()
            .expect("raw binary");
        let error = EmulatorHarness::from_binary(binary, Some(16))
            .err()
            .unwrap_or_else(|| panic!("{language} must be refused"));
        assert!(
            error.to_string().contains("call frame is not modelled"),
            "{language}: {error}"
        );
    }
}
