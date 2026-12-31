use super::super::upward_call_frame_sp;
use super::{CallOutcome, EmulatorHarness};
use fission_emulator::os::linux::image_info::PiePlacement;

/// Each stack argument, and the frame marker and home slots below the stack
/// pointer, lie above the caller's.
#[test]
fn an_upward_call_frame_holds_its_arguments_above_the_callers_stack_pointer() {
    let sp = 0x4000_0040u64;
    let first = (-52i64) as u64;
    assert_eq!(upward_call_frame_sp(sp, 4, first, 0), sp + 64);
    for stack_args in 1..=9u64 {
        let new_sp = upward_call_frame_sp(sp, 4, first, stack_args);
        assert_eq!(new_sp % 64, 0);
        let last = new_sp.wrapping_add(first) - 4 * (stack_args - 1);
        assert!(last >= sp, "{stack_args} stack arguments: {last:#x}");
    }
}

/// PA-RISC `f(a, b, c, d, e, g) = e - g + $global$`: the fifth and sixth
/// words are below the stack pointer and `dp` holds the data pointer.
fn pa_risc_callee() -> fission_loader::loader::LoadedBinary {
    let code: Vec<u8> = [
        0x4bdc_3f99u32, // ldw -52(%sp),%ret0
        0x4bc1_3f91,    // ldw -56(%sp),%r1
        0x083c_041c,    // sub %ret0,%r1,%ret0
        0xe840_c000,    // bv %r0(%rp)
        0x0b7c_061c,    // add %ret0,%dp,%ret0 (delay slot)
    ]
    .iter()
    .flat_map(|word| word.to_be_bytes())
    .collect();
    let mut binary = fission_loader::loader::LoadedBinaryBuilder::new(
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
    .arch_spec("pa-risc:BE:32:default")
    .build()
    .expect("build raw PA-RISC binary");
    binary.global_symbols.insert(0x0002_0000, "$global$".into());
    binary
}

#[test]
fn a_pa_risc_call_passes_stack_arguments_and_the_data_pointer() {
    let mut harness = EmulatorHarness::from_binary_with_placement(
        pa_risc_callee(),
        Some(64),
        PiePlacement::Process,
    )
    .expect("harness");
    let outcome = harness.call(0x1000, &[1, 2, 3, 4, 50, 8]).expect("call");
    assert!(
        matches!(outcome, CallOutcome::Returned(0x0002_002a)),
        "{outcome:?}"
    );
}

/// The frame audit takes the storage below the entry stack pointer for the
/// function's own, which on PA-RISC is its caller's.
#[test]
fn a_frame_on_an_upward_stack_is_not_audited() {
    let refused = EmulatorHarness::from_binary(pa_risc_callee(), Some(64))
        .err()
        .expect("the ground-truth harness refuses PA-RISC");
    assert!(refused.to_string().contains("grows up"), "{refused}");

    let binary = pa_risc_callee();
    let flow = crate::call_sites(&binary, 0x1000).expect("decode PA-RISC");
    let mut harness =
        EmulatorHarness::from_binary_with_placement(binary, Some(64), PiePlacement::Process)
            .expect("harness");
    let refused = harness
        .call_stubbed(0x1000, &[1], &flow, &|_| 0)
        .err()
        .expect("a stubbed call reports the stores outside the frame");
    assert!(refused.to_string().contains("grows up"), "{refused}");
}
