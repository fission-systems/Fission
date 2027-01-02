use super::super::StubbedEnd;
use super::EmulatorHarness;
use fission_loader::loader::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo,
};

/// `code` at `0x1000`, holding the given `(name, address, size)` functions.
fn x86_image(code: &[u8], functions: &[(&str, u64, u64)]) -> LoadedBinary {
    let mut builder = LoadedBinaryBuilder::new("raw.bin".into(), DataBuffer::Heap(code.to_vec()))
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
        .load_spec(fission_core::architecture::BinaryLoadSpec::new(
            "ELF64",
            0x1000,
            "x86:LE:64:default",
            "gcc",
            "test",
        ));
    for &(name, address, size) in functions {
        builder = builder.add_function(FunctionInfo {
            name: name.into(),
            address,
            size,
            ..Default::default()
        });
    }
    builder.build().expect("build raw x86-64 binary")
}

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
    let binary = |size: u64| {
        let rest = code.len() as u64 - size;
        x86_image(&code, &[("f", 0x1000, size), ("next", 0x1000 + size, rest)])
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

/// Behind a call that may not return, what seems to run on into the next
/// function can be a literal pool. The decompiler makes no tail call of it, so
/// a run that gets there does not stop at one either.
#[test]
fn code_behind_a_call_is_not_taken_to_fall_into_the_next_function() {
    let code: &[u8] = &[
        0x85, 0xff, // 0x1000: test edi, edi
        0x78, 0x03, // 0x1002: js 0x1007
        0x89, 0xf8, // 0x1004: mov eax, edi
        0xc3, // 0x1006: ret
        0xe8, 0x08, 0x00, 0x00, 0x00, // 0x1007: call die
        0xb8, 0x05, 0x00, 0x00, 0x00, // 0x100c: mov eax, 5
        0x31, 0xc0, // 0x1011: next: xor eax, eax
        0xc3, // 0x1013: ret
        0xff, 0xe0, // 0x1014: die: jmp rax
    ];
    let functions = [("f", 0x1000, 0x11), ("next", 0x1011, 3), ("die", 0x1014, 2)];
    let flow = crate::call_sites(&x86_image(code, &functions), 0x1000).expect("call_sites");
    assert_eq!(flow.calls.get(&0x1007), Some(&Some(0x100c)));
    assert!(flow.fallthrough_exits.is_empty(), "{flow:?}");
}

#[test]
fn a_stack_word_must_be_initialized_for_this_call() {
    // Interception is before CALL pushes its return address. The seventh
    // SysV argument is at the current RSP. Only the first call sets all
    // eight bytes, even though the second sees mapped, initialized RAM.
    let code = [
        0x6a, 42, // push 42
        0xe8, 0x11, 0, 0, 0, // call sink
        0xc7, 0x04, 0x24, 13, 0, 0, 0, // mov dword ptr [rsp], 13
        0xe8, 5, 0, 0, 0, // call sink
        0x48, 0x83, 0xc4, 8,    // add rsp, 8
        0xc3, // ret
        0xc3, // sink: ret
    ];
    let image = x86_image(&code, &[("f", 0x1000, 24), ("sink", 0x1018, 1)]);
    let flow = crate::call_sites(&image, 0x1000).unwrap();
    let mut harness = EmulatorHarness::from_binary(image, Some(256)).unwrap();
    harness.prepare_call(0x1000, &[]).unwrap();
    let run = harness
        .run_prepared_with_slots(&flow, &super::super::CallStub::returning(&|_| 0), &|_, _| 8)
        .unwrap();
    assert!(matches!(run.end, StubbedEnd::Returned(0)));
    assert_eq!(run.calls.len(), 2);
    assert_eq!(&run.calls[0].args[6..], &[42]);
    assert_eq!(run.calls[1].args.len(), 6);
}
