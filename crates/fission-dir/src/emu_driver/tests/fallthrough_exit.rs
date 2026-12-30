use super::super::StubbedEnd;
use super::EmulatorHarness;
use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder, SectionInfo};

/// Code that runs on into the next function calls it, whether that happens in
/// the middle of a straight run or on the untaken side of a branch. The machine
/// run used to go through the first kind without a stop: the callee's own code
/// ran, no call was recorded, and a tree with the call was `Diverged`.
#[test]
fn falling_into_the_next_function_is_a_tail_call() {
    let code: Vec<u8> = vec![
        0xeb, 0x06, // 0x1000: jmp 0x1008
        0xb8, 0x4d, 0x00, 0x00, 0x00, // 0x1002: mov eax, 77
        0xc3, // 0x1007: ret
        0x48, 0x85, 0xff, // 0x1008: test rdi, rdi
        0x74, 0xf5, // 0x100b: je 0x1002
        0x48, 0xc7, 0xc6, 0x64, 0x00, 0x00, 0x00, // 0x100d: mov rsi, 100
        0x48, 0x8d, 0x04, 0x37, // 0x1014: next: lea rax, [rdi + rsi]
        0xc3, // 0x1018: ret
    ];
    let function = |name: &str, address, size| FunctionInfo {
        name: name.into(),
        address,
        size,
        ..Default::default()
    };
    let load_spec = fission_core::architecture::BinaryLoadSpec::new(
        "ELF64",
        0x1000,
        "x86:LE:64:default",
        "gcc",
        "test",
    );
    let binary = |size: u64| {
        LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.clone()))
            .format("ELF64")
            .is_64bit(true)
            .image_base(0x1000)
            .entry_point(0x1000)
            .add_section(SectionInfo {
                name: ".text".into(),
                virtual_address: 0x1000,
                virtual_size: code.len() as u64,
                file_offset: 0,
                file_size: code.len() as u64,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_function(function("f", 0x1000, size))
            .add_function(function("next", 0x1000 + size, code.len() as u64 - size))
            .load_spec(load_spec.clone())
            .build()
            .expect("build raw x86-64 binary")
    };
    // `f` ends with the `mov`, and with the `je`.
    for (size, last) in [(0x14, 0x100d), (0xd, 0x100b)] {
        let binary = binary(size);
        let flow = crate::call_sites(&binary, 0x1000).expect("call_sites");
        assert_eq!(
            flow.fallthrough_exits,
            [(0x1000 + size, last)].into_iter().collect()
        );
        let mut harness = EmulatorHarness::from_binary(binary, Some(256)).expect("harness");
        let run = harness
            .call_stubbed(0x1000, &[5, 7], &flow, &|_| 0x2a)
            .expect("call_stubbed");
        assert!(
            matches!(run.end, StubbedEnd::Returned(0x2a)),
            "{:?}",
            run.end
        );
        let [call] = run.calls.as_slice() else {
            panic!("one call: {:?}", run.calls);
        };
        assert_eq!(call.site, last);
        let second = if last == 0x100d { 100 } else { 7 };
        assert_eq!(call.args[..2], [5, second]);

        let run = harness
            .call_stubbed(0x1000, &[0, 7], &flow, &|_| 0x2a)
            .expect("call_stubbed");
        assert!(run.calls.is_empty(), "{:?}", run.calls);
        assert!(matches!(run.end, StubbedEnd::Returned(77)), "{:?}", run.end);

        // A position-independent image runs at another address.
        harness.image_bias = 0x400000;
        let relocated = harness.relocate_flow(&flow);
        assert_eq!(
            relocated.fallthrough_exits,
            [(0x401000 + size, 0x400000 + last)].into_iter().collect()
        );
    }
}
