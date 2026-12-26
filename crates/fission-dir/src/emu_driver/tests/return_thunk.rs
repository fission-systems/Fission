use super::EmulatorHarness;

/// `jmp __x86_return_thunk` is the function's `ret`: the machine returns with
/// the value it computed, and no call is stubbed or expected of the tree.
#[test]
fn a_jump_to_a_return_thunk_returns_without_a_call() {
    // 0x1000: lea eax, [rdi+rsi]
    // 0x1003: jmp 0x1008
    // 0x1008: ret            (__x86_return_thunk)
    let code: Vec<u8> = vec![0x8d, 0x04, 0x37, 0xe9, 0x00, 0x00, 0x00, 0x00, 0xc3];
    let function = |name: &str, address, size| fission_loader::loader::FunctionInfo {
        name: name.into(),
        address,
        size,
        ..Default::default()
    };
    let binary = fission_loader::loader::LoadedBinaryBuilder::new(
        "raw.bin".into(),
        fission_loader::loader::DataBuffer::Heap(code.clone()),
    )
    .format("ELF64")
    .is_64bit(true)
    .image_base(0x1000)
    .entry_point(0x1000)
    .add_section(fission_loader::loader::SectionInfo {
        name: ".text".into(),
        virtual_address: 0x1000,
        virtual_size: code.len() as u64,
        file_offset: 0,
        file_size: code.len() as u64,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    })
    .add_function(function("f", 0x1000, 8))
    .add_function(function("__x86_return_thunk", 0x1008, 1))
    .load_spec(fission_core::architecture::BinaryLoadSpec::new(
        "ELF64",
        0x1000,
        "x86:LE:64:default",
        "gcc",
        "test",
    ))
    .build()
    .expect("build raw x86-64 binary");
    let flow = crate::call_sites(&binary, 0x1000).expect("decode x86-64 call_sites");
    assert_eq!(
        flow.return_jumps.iter().copied().collect::<Vec<_>>(),
        [0x1003]
    );
    assert!(flow.tail_jumps.is_empty());
    let mut harness = EmulatorHarness::from_binary(binary, Some(256)).expect("harness");
    let run = harness
        .call_stubbed(0x1000, &[2, 3], &flow, &|_| 0x2a)
        .expect("call_stubbed");
    assert!(run.calls.is_empty(), "{:?}", run.calls);
    assert!(
        matches!(run.end, super::super::StubbedEnd::Returned(5)),
        "{:?}",
        run.end
    );

    // The same jump site must be recognized at its guest address for PIE.
    harness.image_bias = 0x400000;
    let relocated = harness.relocate_flow(&flow);
    assert_eq!(
        relocated.return_jumps.iter().copied().collect::<Vec<_>>(),
        [0x401003]
    );
}
