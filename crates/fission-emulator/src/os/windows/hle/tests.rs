#[cfg(test)]
mod heap_realloc_tests {
    use super::super::memory_and_crt::{handle_heap_realloc, heap_alloc_mapped};
    use super::super::*;
    use crate::os::LinuxEnv;
    use crate::pcode::state::MachineState;

    /// A real emulator (a SysV x86-64 one; `HeapReAlloc`'s arguments are read
    /// through its calling convention: rdi, rsi, rdx, rcx).
    pub(super) fn emulator() -> Emulator {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_static_printf_malloc.elf");
        let binary = fission_loader::loader::LoadedBinary::from_file(&path).expect("load ELF");
        let mut state = MachineState::new();
        crate::os::linux::loader::load_elf(&mut state, &binary).expect("load_elf");
        let load_spec = binary.load_spec().expect("load spec").clone();
        let sleigh =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
                &load_spec,
            )
            .expect("sleigh frontends")
            .into_iter()
            .next()
            .expect("a sleigh frontend");
        let arch = crate::arch::ArchInfo::from_language_id(
            load_spec.pair.language_id.as_str(),
            Some(&binary),
        )
        .expect("arch");
        Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).expect("emulator")
    }

    fn call_realloc(emu: &mut Emulator, env: &WindowsEnv, flags: u64, ptr: u64, bytes: u64) -> u64 {
        emu.write_register_u64("rdi", 0).unwrap();
        emu.write_register_u64("rsi", flags).unwrap();
        emu.write_register_u64("rdx", ptr).unwrap();
        emu.write_register_u64("rcx", bytes).unwrap();
        handle_heap_realloc(emu, env).expect("HeapReAlloc");
        emu.read_register_u64("rax").unwrap()
    }

    #[test]
    fn heap_realloc_carries_the_old_contents_into_a_mapped_block() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let old = heap_alloc_mapped(&mut emu, &env, 16);
        let ram = emu.state.ram_space();
        let payload: Vec<u8> = (1..=16).collect();
        emu.state.write_ram_unwatched(old, &payload).unwrap();

        let new = call_realloc(&mut emu, &env, 0, old, 4096);
        assert_ne!(new, 0);
        assert_ne!(new, old, "a larger request moves the block");
        assert_eq!(emu.state.read_space(ram, new, 16).unwrap(), payload);
        // The whole new block is mapped, not just where the allocation began.
        assert!(emu.state.page_map.is_mapped(new + 4095));
        assert!(!env.heap.lock().unwrap().allocations.contains_key(&old));
    }

    #[test]
    fn heap_realloc_to_a_smaller_size_keeps_what_fits_and_rejects_a_foreign_pointer() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let old = heap_alloc_mapped(&mut emu, &env, 32);
        let ram = emu.state.ram_space();
        let payload: Vec<u8> = (0..32).collect();
        emu.state.write_ram_unwatched(old, &payload).unwrap();

        let new = call_realloc(&mut emu, &env, 0, old, 8);
        assert_eq!(emu.state.read_space(ram, new, 8).unwrap(), payload[..8]);

        // A pointer the heap never returned is NULL, not a fresh allocation.
        assert_eq!(call_realloc(&mut emu, &env, 0, 0xdead_0000, 8), 0);
    }
}

/// Sizes the guest chooses must not become host allocations of that size.
#[cfg(test)]
mod guest_size_tests {
    use super::super::console_io::{handle_write_console_a, handle_write_console_w};
    use super::super::memory_and_crt::{
        handle_heap_alloc, handle_virtual_alloc, heap_alloc_mapped,
    };
    use super::super::*;
    use super::heap_realloc_tests::emulator;

    fn set_args(emu: &mut Emulator, args: [u64; 4]) {
        for (reg, value) in ["rdi", "rsi", "rdx", "rcx"].into_iter().zip(args) {
            emu.write_register_u64(reg, value).unwrap();
        }
    }

    /// `HeapAlloc(heap, HEAP_ZERO_MEMORY, (SIZE_T)-1)` is NULL. The zeroing
    /// built a host buffer of the requested size before looking at whether
    /// the allocation had succeeded.
    #[test]
    fn heap_alloc_of_an_impossible_size_with_zeroing_is_null() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        set_args(&mut emu, [0, 8, u64::MAX, 0]);
        handle_heap_alloc(&mut emu, &env).expect("HeapAlloc");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 0);

        // Positive control: an ordinary zeroed allocation is mapped and zero,
        // even where the heap's pages held something before.
        set_args(&mut emu, [0, 8, 0x3000, 0]);
        handle_heap_alloc(&mut emu, &env).expect("HeapAlloc");
        let block = emu.read_register_u64("rax").unwrap();
        assert_ne!(block, 0);
        let ram = emu.state.ram_space();
        assert_eq!(
            emu.state.read_space(ram, block, 0x3000).unwrap(),
            vec![0u8; 0x3000]
        );
    }

    fn virtual_alloc(emu: &mut Emulator, address: u64, size: u64) -> u64 {
        const MEM_COMMIT_RESERVE: u64 = 0x3000;
        const PAGE_READWRITE: u64 = 4;
        set_args(emu, [address, size, MEM_COMMIT_RESERVE, PAGE_READWRITE]);
        handle_virtual_alloc(emu).expect("VirtualAlloc");
        emu.read_register_u64("rax").unwrap()
    }

    /// Pages `VirtualAlloc` brings into being are zero for the whole region,
    /// and pages that were already committed keep their contents. It wrote
    /// zeros over the first megabyte either way: stale bytes past it in a
    /// region that reuses freed addresses, and a wiped megabyte when a
    /// program committed memory it was already using.
    #[test]
    fn virtual_alloc_zeroes_new_pages_and_keeps_committed_ones() {
        let mut emu = emulator();
        const LEN: u64 = 0x30_0000;
        let base = virtual_alloc(&mut emu, 0, LEN);
        assert_ne!(base, 0);
        let ram = emu.state.ram_space();
        let far = base + 0x28_0000;
        emu.state.write_ram_unwatched(base, b"near").unwrap();
        emu.state.write_ram_unwatched(far, b"far!").unwrap();

        // Committing what is committed changes nothing.
        assert_eq!(virtual_alloc(&mut emu, base, LEN), base);
        assert_eq!(emu.state.read_space(ram, base, 4).unwrap(), b"near");
        assert_eq!(emu.state.read_space(ram, far, 4).unwrap(), b"far!");

        // Released and allocated again, the same addresses are fresh.
        emu.state.page_map.unmap_region(base, LEN);
        assert_eq!(virtual_alloc(&mut emu, base, LEN), base);
        assert_eq!(emu.state.read_space(ram, base, 4).unwrap(), [0u8; 4]);
        assert_eq!(emu.state.read_space(ram, far, 4).unwrap(), [0u8; 4]);
    }

    /// `WriteConsoleW` doubled the character count unchecked, and both
    /// console writes read a buffer of whatever length the guest named.
    #[test]
    fn a_console_write_of_an_impossible_length_fails_in_the_guest() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let text = heap_alloc_mapped(&mut emu, &env, 16);
        let written = heap_alloc_mapped(&mut emu, &env, 8);
        let ram = emu.state.ram_space();
        emu.state.write_ram_unwatched(text, b"h\0i\0").unwrap();

        for count in [u64::MAX, 0x8000_0000, 0x7FFF_FFFF] {
            set_args(&mut emu, [0, text, count, written]);
            handle_write_console_w(&mut emu).expect("WriteConsoleW");
            assert_eq!(emu.read_register_u64("rax").unwrap(), 0, "FALSE");
            assert_eq!(emu.win_last_error, 998, "ERROR_NOACCESS");
            set_args(&mut emu, [0, text, count, written]);
            handle_write_console_a(&mut emu).expect("WriteConsoleA");
            assert_eq!(emu.read_register_u64("rax").unwrap(), 0, "FALSE");
        }
        assert!(emu.vfs.files[&1].content.is_empty(), "nothing was written");

        // Positive control: a real write succeeds and reports its length.
        // The count is a DWORD, so whatever the upper half of the register
        // holds is not part of it -- doubled unchecked, `1 << 63` overflowed.
        set_args(&mut emu, [0, text, (1 << 63) | 2, written]);
        handle_write_console_w(&mut emu).expect("WriteConsoleW");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 1);
        assert_eq!(emu.state.read_space(ram, written, 4).unwrap(), [2, 0, 0, 0]);
        assert_eq!(emu.vfs.files[&1].content.as_slice(), b"hi");
    }
}

#[cfg(test)]
mod module_file_name_tests {
    use super::super::modules::module_file_name_reply;

    #[test]
    fn a_zero_sized_buffer_gets_nothing_and_does_not_wrap() {
        assert_eq!(module_file_name_reply("C:\\a.exe", 0), (Vec::new(), 0));
    }

    #[test]
    fn a_fitting_buffer_gets_the_path_and_its_length() {
        let (bytes, ret) = module_file_name_reply("C:\\a.exe", 64);
        assert_eq!(bytes, b"C:\\a.exe\0");
        assert_eq!(ret, 8);
    }

    #[test]
    fn a_small_buffer_gets_a_truncated_nul_terminated_path_and_size() {
        let (bytes, ret) = module_file_name_reply("C:\\a.exe", 4);
        assert_eq!(bytes, b"C:\\\0");
        assert_eq!(ret, 4);
    }
}

/// The Win32 HLE answers in the guest's own ABI: string lengths are `int`s,
/// structures and scalars have their 32-bit sizes on a 32-bit guest.
#[cfg(test)]
mod win32_abi_tests {
    use super::super::console_io::{
        handle_get_startup_info_a, handle_get_startup_info_w, handle_multi_byte_to_wide_char,
        handle_wide_char_to_multi_byte,
    };
    use super::super::memory_and_crt::heap_alloc_mapped;
    use super::super::modules::handle_get_system_info;
    use super::super::*;
    use super::heap_realloc_tests::emulator;
    use crate::arch::ArchInfo;

    const RAM_BASE: u64 = 0x3000_0000;

    /// A mapped page of guest memory, filled with `0xEE` so a write shows.
    fn scratch(emu: &mut Emulator, at: u64) -> u64 {
        use crate::pcode::page_map::prot;
        emu.state.page_map.map_region(at, 0x1000, prot::RW, true);
        emu.state.write_ram_unwatched(at, &[0xEE; 0x1000]).unwrap();
        at
    }

    fn put(emu: &mut Emulator, at: u64, bytes: &[u8]) {
        emu.state.write_ram_unwatched(at, bytes).unwrap();
    }

    fn get(emu: &mut Emulator, at: u64, len: usize) -> Vec<u8> {
        let ram = emu.state.ram_space();
        emu.state.read_space(ram, at, len).unwrap()
    }

    /// SysV-register arguments, the harness emulator's convention.
    fn args64(emu: &mut Emulator, args: &[u64]) {
        for (reg, value) in ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
            .into_iter()
            .zip(args)
        {
            emu.write_register_u64(reg, *value).unwrap();
        }
    }

    /// Make the guest a 32-bit Windows one and place `args` on its stack
    /// the way `stdcall` passes them, above a return address.
    fn as_win32(emu: &mut Emulator, args: &[u32]) {
        emu.arch = ArchInfo::x86_32_win();
        let stack = scratch(emu, RAM_BASE + 0x8000);
        let sp = stack + 0x800;
        emu.write_register_u64("ESP", sp).unwrap();
        let mut frame = 0xDEAD_u32.to_le_bytes().to_vec();
        for value in args {
            frame.extend_from_slice(&value.to_le_bytes());
        }
        put(emu, sp, &frame);
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// `MultiByteToWideChar(..., -1, ...)` means "NUL-terminated". The
    /// length is an `int` in a register whose upper half the caller does not
    /// set (`mov r9d, -1` leaves `0x00000000FFFFFFFF`), so reading it as a
    /// 64-bit number made -1 four billion: a read of that many bytes.
    #[test]
    fn multi_byte_to_wide_char_reads_its_lengths_as_ints() {
        let mut emu = emulator();
        let buf = scratch(&mut emu, RAM_BASE);
        put(&mut emu, buf, b"hi\0XYZ");
        let out = buf + 0x100;
        // (codepage, flags, src, -1, dst, 0): the size needed, NUL included.
        args64(&mut emu, &[65001, 0, buf, 0xFFFF_FFFF, out, 0]);
        handle_multi_byte_to_wide_char(&mut emu).expect("MultiByteToWideChar");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 3);
        // And with room, the string and its NUL.
        args64(
            &mut emu,
            &[65001, 0, buf, 0xFFFF_FFFF, out, 0xFFFF_FFFF_0000_0010],
        );
        handle_multi_byte_to_wide_char(&mut emu).expect("MultiByteToWideChar");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 3);
        assert_eq!(get(&mut emu, out, 6), wide("hi\0"));

        // An explicit length is exactly that many bytes, and no NUL is
        // added that the input did not have.
        let out2 = buf + 0x200;
        args64(&mut emu, &[65001, 0, buf, 2, out2, 16]);
        handle_multi_byte_to_wide_char(&mut emu).expect("MultiByteToWideChar");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 2);
        assert_eq!(get(&mut emu, out2, 6), [b'h', 0, b'i', 0, 0xEE, 0xEE]);

        // A buffer too small is an error, not a truncation.
        args64(&mut emu, &[65001, 0, buf, 0xFFFF_FFFF, out2, 1]);
        handle_multi_byte_to_wide_char(&mut emu).expect("MultiByteToWideChar");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 0);
        assert_eq!(emu.win_last_error, 122, "ERROR_INSUFFICIENT_BUFFER");
    }

    /// `WideCharToMultiByte`'s `cchWideChar` was ignored: the input was read
    /// to its first NUL whatever the caller said its length was.
    #[test]
    fn wide_char_to_multi_byte_converts_the_length_it_is_given() {
        let mut emu = emulator();
        let buf = scratch(&mut emu, RAM_BASE);
        let mut text = wide("hiXY");
        text.extend_from_slice(&[0, 0]);
        put(&mut emu, buf, &text);
        let out = buf + 0x100;
        args64(&mut emu, &[65001, 0, buf, 2, out, 16]);
        handle_wide_char_to_multi_byte(&mut emu).expect("WideCharToMultiByte");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 2);
        assert_eq!(get(&mut emu, out, 3), [b'h', b'i', 0xEE]);

        // Positive control: -1 (as an int) is "to the NUL, NUL included".
        args64(&mut emu, &[65001, 0, buf, 0xFFFF_FFFF, out, 16]);
        handle_wide_char_to_multi_byte(&mut emu).expect("WideCharToMultiByte");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 5);
        assert_eq!(get(&mut emu, out, 5), b"hiXY\0");
    }

    /// The CRT's `realloc` copied the *new* size out of the old block, so a
    /// grown block came back holding whatever was allocated after the old
    /// one -- another allocation's data.
    #[test]
    fn crt_realloc_copies_only_the_old_block() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let malloc = |emu: &mut Emulator, size: u64| {
            args64(emu, &[size]);
            env.dispatch_hle(emu, "malloc").expect("malloc");
            emu.read_register_u64("rax").unwrap()
        };
        let a = malloc(&mut emu, 16);
        let b = malloc(&mut emu, 16);
        put(&mut emu, a, &[0xAA; 16]);
        put(&mut emu, b, &[0xBB; 16]);
        args64(&mut emu, &[a, 64]);
        env.dispatch_hle(&mut emu, "realloc").expect("realloc");
        let c = emu.read_register_u64("rax").unwrap();
        assert_ne!(c, 0);
        assert_eq!(get(&mut emu, c, 16), [0xAA; 16], "the old contents");
        assert!(
            !get(&mut emu, c + 16, 48).contains(&0xBB),
            "nothing of the next allocation"
        );
    }

    /// A 32-bit guest's `time32_t`, `CONDITION_VARIABLE`, `STARTUPINFOW` and
    /// `SYSTEM_INFO` are 4, 4, 68 and 36 bytes. Each was written at its
    /// 64-bit size, over whatever the guest kept after it.
    #[test]
    fn a_32_bit_guest_gets_32_bit_sizes() {
        let env = WindowsEnv::new();
        let check = |name: &str, size: usize| {
            let mut emu = emulator();
            let buf = scratch(&mut emu, RAM_BASE);
            as_win32(&mut emu, &[buf as u32]);
            match name {
                "GetStartupInfoW" => handle_get_startup_info_w(&mut emu).unwrap(),
                "GetStartupInfoA" => handle_get_startup_info_a(&mut emu).unwrap(),
                "GetSystemInfo" => handle_get_system_info(&mut emu).unwrap(),
                _ => {
                    env.dispatch_hle(&mut emu, name).expect(name);
                }
            }
            let bytes = get(&mut emu, buf, size + 4);
            assert_eq!(
                &bytes[size..],
                [0xEE; 4],
                "{name}: nothing past {size} bytes"
            );
            assert_ne!(&bytes[..size], &[0xEE; 4096][..size], "{name}: written");
            bytes
        };
        check("_time32", 4);
        check("time", 4);
        check("InitializeConditionVariable", 4);
        let startup = check("GetStartupInfoW", 68);
        assert_eq!(&startup[..4], 68u32.to_le_bytes(), "cb");
        check("GetStartupInfoA", 68);
        let info = check("GetSystemInfo", 36);
        assert_eq!(&info[..2], [0, 0], "PROCESSOR_ARCHITECTURE_INTEL");
        assert_eq!(&info[4..8], 0x1000u32.to_le_bytes(), "dwPageSize");
        assert_eq!(&info[20..24], 1u32.to_le_bytes(), "dwNumberOfProcessors");
        assert_eq!(
            &info[28..32],
            0x1_0000u32.to_le_bytes(),
            "dwAllocationGranularity"
        );
    }

    /// And a 64-bit guest keeps its 64-bit sizes -- including
    /// `STARTUPINFOA`, which was written at its 32-bit 68 bytes there.
    #[test]
    fn a_64_bit_guest_keeps_64_bit_sizes() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let buf = scratch(&mut emu, RAM_BASE);
        for (name, size) in [
            ("_time64", 8usize),
            ("time", 8),
            ("_time32", 4),
            ("InitializeConditionVariable", 8),
            ("GetStartupInfoA", 104),
            ("GetStartupInfoW", 104),
            ("GetSystemInfo", 48),
        ] {
            put(&mut emu, buf, &[0xEE; 0x200]);
            args64(&mut emu, &[buf]);
            env.dispatch_hle(&mut emu, name).expect(name);
            let bytes = get(&mut emu, buf, size + 4);
            assert_eq!(
                &bytes[size..],
                [0xEE; 4],
                "{name}: nothing past {size} bytes"
            );
            assert_ne!(
                &bytes[size - 4..size],
                [0xEE; 4],
                "{name}: written to {size}"
            );
        }
    }

    #[test]
    fn windows_heap_syncs_with_pe_image_info_heap_base() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let custom_heap = 0x1_4020_0000u64;
        emu.pe_image_info = Some(crate::os::windows::image_info::PeImageInfo {
            image_base: 0x1_4000_0000,
            entry: 0x1_4000_1000,
            start_code: 0x1_4000_1000,
            end_code: 0x1_4000_2000,
            start_data: 0x1_4000_2000,
            end_data: 0x1_4000_3000,
            start_stack: 0x7FFF_FFFF_EFE0,
            stack_limit: 0x7FFF_FF7F_F000,
            peb_addr: crate::os::windows::peb_teb::PEB_ADDR_64,
            teb_addr: crate::os::windows::peb_teb::TEB_ADDR_64,
            module_path: "test.exe".to_string(),
            is_64bit: true,
            heap_base: custom_heap,
        });

        env.dispatch_hle(&mut emu, "GetProcessHeap")
            .expect("GetProcessHeap");
        assert_eq!(emu.read_register_u64("rax").unwrap(), custom_heap);

        let ptr = heap_alloc_mapped(&mut emu, &env, 64);
        assert!(
            ptr >= custom_heap + 0x20000,
            "heap allocation 0x{ptr:x} collided with image_info path region"
        );
        assert!(emu.state.page_map.is_mapped(ptr));
    }
}

#[cfg(test)]
mod concolic_state_tests {
    use super::super::*;

    /// What a TTD seek relies on for a Windows guest: put the environment back
    /// and the same calls give the same answers. The allocator cursor, the
    /// `_initterm` cursors and the thread table all moved in between.
    #[test]
    fn a_restored_windows_environment_repeats_its_allocations_and_cursors() {
        let env = WindowsEnv::new();
        let saved = env
            .capture_concolic_state()
            .expect("capture")
            .expect("a Windows snapshot");

        let first = env.heap.lock().unwrap().alloc(48);
        let second = env.heap.lock().unwrap().alloc(48);
        assert_ne!(first, second);
        env.initterm.lock().unwrap().push(InitTermCall {
            cursor: 1,
            end: 2,
            caller_return: 3,
            entry_sp: 4,
        });
        env.imports.lock().unwrap().clear();

        env.restore_concolic_state(Some(&*saved)).expect("restore");
        assert_eq!(
            env.heap.lock().unwrap().alloc(48),
            first,
            "a replayed HeapAlloc returned another pointer"
        );
        assert!(
            env.initterm.lock().unwrap().is_empty(),
            "an _initterm cursor from the abandoned future survived"
        );
    }

    /// The byte budget sees what a Windows snapshot holds, and a content
    /// fingerprint tells two heaps apart (an opaque "has state" did not).
    #[test]
    fn a_windows_snapshot_reports_its_size_and_content() {
        let env = WindowsEnv::new();
        let empty = env.capture_concolic_state().unwrap().unwrap();
        for _ in 0..1000 {
            env.heap.lock().unwrap().alloc(48);
        }
        let full = env.capture_concolic_state().unwrap().unwrap();
        assert!(
            env.concolic_state_bytes(&*full) >= env.concolic_state_bytes(&*empty) + 1000 * 32,
            "1000 allocations were not counted"
        );
        assert_ne!(
            env.describe_concolic_state(&*empty),
            env.describe_concolic_state(&*full)
        );
        assert_eq!(
            env.describe_concolic_state(&*full),
            env.describe_concolic_state(&*env.capture_concolic_state().unwrap().unwrap()),
            "the same state fingerprints differently"
        );
    }

    #[test]
    fn another_environments_snapshot_is_refused() {
        let env = WindowsEnv::new();
        let foreign: std::sync::Arc<dyn std::any::Any + Send + Sync> = std::sync::Arc::new(0u32);
        assert!(env.restore_concolic_state(Some(&*foreign)).is_err());
        assert!(env.restore_concolic_state(None).is_err());
    }
}

#[cfg(test)]
mod get_context_tests {
    use super::super::*;
    use super::heap_realloc_tests::emulator;

    const BUF: u64 = 0x2000_0000;

    fn call(emu: &mut Emulator, env: &WindowsEnv, name: &str, handle: u64, ctx: u64) -> u64 {
        emu.write_register_u64("rdi", handle).unwrap();
        emu.write_register_u64("rsi", ctx).unwrap();
        env.dispatch_hle(emu, name).expect(name);
        emu.read_register_u64("rax").unwrap()
    }

    fn context_with_flags(emu: &mut Emulator, flags: u32) {
        emu.state.page_map.map_region(
            BUF,
            0x1000,
            crate::pcode::page_map::prot::RW | crate::pcode::page_map::prot::ANON,
            true,
        );
        let ram = emu.state.ram_space();
        emu.state.write_space(ram, BUF, &[0xAA; 0x100]).unwrap();
        emu.state
            .write_space(ram, BUF + 0x30, &flags.to_le_bytes())
            .unwrap();
    }

    #[test]
    fn debug_registers_are_zero_and_the_rest_is_untouched() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        context_with_flags(&mut emu, 0x0010_0010);
        assert_eq!(call(&mut emu, &env, "NtGetContextThread", !1u64, BUF), 0);
        let ram = emu.state.ram_space();
        assert_eq!(
            emu.state.read_space(ram, BUF + 0x48, 48).unwrap(),
            vec![0u8; 48]
        );
        assert_eq!(
            emu.state.read_space(ram, BUF + 0x40, 8).unwrap(),
            vec![0xAA; 8]
        );
        assert_eq!(
            emu.state.read_space(ram, BUF + 0x78, 8).unwrap(),
            vec![0xAA; 8]
        );
    }

    #[test]
    fn get_thread_context_returns_a_bool() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        context_with_flags(&mut emu, 0x0010_0010);
        assert_eq!(call(&mut emu, &env, "GetThreadContext", !1u64, BUF), 1);
    }

    #[test]
    fn other_parts_and_other_threads_are_counted_misses() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        context_with_flags(&mut emu, 0x0010_001F);
        let before = emu.metrics.hle_miss_total();
        assert_eq!(
            call(&mut emu, &env, "NtGetContextThread", !1u64, BUF),
            0xC000_0002
        );
        assert_eq!(call(&mut emu, &env, "GetThreadContext", !1u64, BUF), 0);
        context_with_flags(&mut emu, 0x0010_0010);
        assert_eq!(
            call(&mut emu, &env, "NtGetContextThread", 0x7777, BUF),
            0xC000_0002
        );
        assert_eq!(emu.metrics.hle_miss_total(), before + 3);
    }

    /// A `CONTEXT` pointer at the top of the address space is a fault: the
    /// offset added to it does not panic or wrap into low memory.
    #[test]
    fn a_context_at_the_top_of_the_address_space_is_an_access_violation() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        for ctx in [u64::MAX, u64::MAX - 0x30, u64::MAX - 0x50] {
            assert_eq!(
                call(&mut emu, &env, "NtGetContextThread", !1u64, ctx),
                0xC000_0005,
                "{ctx:#x}"
            );
        }
    }

    /// `GetThreadContext` on a `CONTEXT` it cannot read leaves
    /// `ERROR_NOACCESS`; a request it does not answer leaves
    /// `ERROR_CALL_NOT_IMPLEMENTED`.
    #[test]
    fn get_thread_context_sets_the_last_error_for_its_failure() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        assert_eq!(
            call(&mut emu, &env, "GetThreadContext", !1u64, 0x7000_0000),
            0
        );
        assert_eq!(emu.win_last_error, 998);
        assert_eq!(call(&mut emu, &env, "GetThreadContext", !1u64, u64::MAX), 0);
        assert_eq!(emu.win_last_error, 998);
        context_with_flags(&mut emu, 0x0010_001F);
        assert_eq!(call(&mut emu, &env, "GetThreadContext", !1u64, BUF), 0);
        assert_eq!(emu.win_last_error, 120);
    }

    #[test]
    fn a_32_bit_guests_pseudo_handle_is_the_current_thread() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        // A 32-bit guest: CONTEXT_i386 | CONTEXT_DEBUG_REGISTERS at offset 0,
        // and GetCurrentThread() is 0xFFFF_FFFE, not !1u64.
        emu.arch.pointer_size = 4;
        context_with_flags(&mut emu, 0);
        let ram = emu.state.ram_space();
        emu.state
            .write_space(ram, BUF, &0x0001_0010u32.to_le_bytes())
            .unwrap();
        assert_eq!(
            call(&mut emu, &env, "NtGetContextThread", 0xFFFF_FFFE, BUF),
            0
        );
        assert_eq!(
            emu.state.read_space(ram, BUF + 4, 24).unwrap(),
            vec![0u8; 24]
        );
        assert_eq!(
            emu.state.read_space(ram, BUF + 28, 4).unwrap(),
            vec![0xAA; 4]
        );
    }
}

/// The guest-facing half of `NtQueryInformationProcess`: argument handling,
/// the length check and the `ReturnLength` write.
#[cfg(test)]
mod nt_query_tests {
    use super::super::*;
    use super::heap_realloc_tests::emulator;
    use crate::pcode::page_map::prot;

    const BUFFER: u64 = 0x5000_0000;
    const RETURN_LENGTH: u64 = 0x5000_0100;

    fn call(emu: &mut Emulator, class: u64, buffer: u64, length: u64, return_length: u64) -> u32 {
        for (reg, value) in ["rdi", "rsi", "rdx", "rcx", "r8"].into_iter().zip([
            !0u64,
            class,
            buffer,
            length,
            return_length,
        ]) {
            emu.write_register_u64(reg, value).unwrap();
        }
        crate::os::windows::nt_info::handle_query_information_process(emu, 1000).unwrap();
        emu.read_register_u64("rax").unwrap() as u32
    }

    fn mapped() -> Emulator {
        let mut emu = emulator();
        emu.state
            .page_map
            .map_region(BUFFER, 0x1000, prot::RW | prot::ANON, true);
        emu
    }

    #[test]
    fn debug_flags_are_written_with_the_length() {
        let mut emu = mapped();
        let ram = emu.state.ram_space();
        let status = call(&mut emu, 31, BUFFER, 4, RETURN_LENGTH);
        assert_eq!(status, 0);
        assert_eq!(emu.state.read_space(ram, BUFFER, 4).unwrap(), [1, 0, 0, 0]);
        assert_eq!(
            emu.state.read_space(ram, RETURN_LENGTH, 4).unwrap(),
            [4, 0, 0, 0]
        );
    }

    #[test]
    fn a_short_buffer_gets_the_length_mismatch_and_is_left_alone() {
        let mut emu = mapped();
        let ram = emu.state.ram_space();
        emu.state.write_ram_unwatched(BUFFER, &[0xAA; 8]).unwrap();
        let status = call(&mut emu, 7, BUFFER, 4, RETURN_LENGTH);
        assert_eq!(status, 0xC000_0004);
        assert_eq!(emu.state.read_space(ram, BUFFER, 8).unwrap(), [0xAA; 8]);
        // The needed size: a pointer.
        assert_eq!(
            emu.state.read_space(ram, RETURN_LENGTH, 4).unwrap(),
            [8, 0, 0, 0]
        );
    }

    #[test]
    fn a_missing_debug_object_is_reported_and_its_handle_is_zero() {
        let mut emu = mapped();
        let ram = emu.state.ram_space();
        emu.state.write_ram_unwatched(BUFFER, &[0xAA; 8]).unwrap();
        assert_eq!(call(&mut emu, 30, BUFFER, 8, 0), 0xC000_0353);
        assert_eq!(emu.state.read_space(ram, BUFFER, 8).unwrap(), [0; 8]);
    }

    #[test]
    fn an_unmodelled_class_is_a_counted_miss_not_an_invented_answer() {
        let mut emu = mapped();
        let before = emu.metrics.hle_miss_count("NtQueryInformationProcess");
        assert_eq!(call(&mut emu, 27, BUFFER, 64, 0), 0xC000_0002);
        assert_eq!(
            emu.metrics.hle_miss_count("NtQueryInformationProcess"),
            before + 1
        );
    }
}

#[cfg(test)]
mod module_handle_tests {
    use super::super::modules::{
        ERROR_MOD_NOT_FOUND, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, handle_get_module_handle_a,
        handle_get_module_handle_ex, handle_get_module_handle_w, handle_load_library_a,
        handle_load_library_w, resolve_module_from_address, resolve_module_handle,
    };
    use super::super::*;
    use super::heap_realloc_tests::emulator;
    use crate::pcode::page_map::prot;

    const BUF: u64 = 0x5000_0000;
    const OUT_PTR: u64 = 0x5000_0400;
    const IMG_BASE: u64 = 0x1_4000_0000;

    fn setup() -> (Emulator, WindowsEnv) {
        let mut emu = emulator();
        emu.state
            .page_map
            .map_region(BUF, 0x1000, prot::RW | prot::ANON, true);
        let env = WindowsEnv::new();
        *env.image.lock().unwrap() = Some((IMG_BASE, 0x4000, true, "sample.exe".to_string()));
        (emu, env)
    }

    fn write_cstr(emu: &mut Emulator, addr: u64, s: &str) {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        emu.state.write_ram_unwatched(addr, &bytes).unwrap();
    }

    fn write_wstr(emu: &mut Emulator, addr: u64, s: &str) {
        let mut bytes = Vec::new();
        for unit in s.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0]);
        emu.state.write_ram_unwatched(addr, &bytes).unwrap();
    }

    #[test]
    fn non_ascii_module_names_are_not_found_instead_of_panicking() {
        let (mut emu, env) = setup();
        let ret_reg = emu.arch.cc.return_reg();
        let arg0 = emu.arch.cc.arg_regs()[0];
        // Six UTF-8 bytes: `len() - 4` lands inside the first character.
        for name in ["中文", "中文.exe", "中文.dll"] {
            assert_eq!(resolve_module_handle(&env, Some(name), true), 0, "{name}");
            write_wstr(&mut emu, BUF, name);
            emu.write_register_u64(arg0, BUF).unwrap();
            handle_get_module_handle_w(&mut emu, &env).unwrap();
            assert_eq!(emu.read_register_u64(ret_reg).unwrap(), 0, "{name}");
            assert_eq!(emu.win_last_error, ERROR_MOD_NOT_FOUND, "{name}");
            emu.write_register_u64(arg0, BUF).unwrap();
            handle_load_library_w(&mut emu, &env).unwrap();
            assert_eq!(emu.read_register_u64(ret_reg).unwrap(), 0, "{name}");
            assert_eq!(emu.win_last_error, ERROR_MOD_NOT_FOUND, "{name}");
        }
        // The ASCII suffix rules still apply.
        assert_eq!(
            resolve_module_handle(&env, Some("C:\\dir\\SAMPLE.EXE"), true),
            IMG_BASE
        );
        assert_eq!(resolve_module_handle(&env, Some("sample"), true), IMG_BASE);
    }

    #[test]
    fn addresses_in_the_mapped_tail_of_the_last_page_belong_to_the_image() {
        let env = WindowsEnv::new();
        // The last section ends mid-page; the loader maps the whole page.
        *env.image.lock().unwrap() = Some((IMG_BASE, 0x3123, true, "sample.exe".to_string()));
        assert_eq!(
            resolve_module_from_address(&env, IMG_BASE + 0x3200, true),
            IMG_BASE
        );
        assert_eq!(
            resolve_module_from_address(&env, IMG_BASE + 0x3fff, true),
            IMG_BASE
        );
        assert_eq!(
            resolve_module_from_address(&env, IMG_BASE + 0x4000, true),
            0
        );
        assert_eq!(resolve_module_from_address(&env, IMG_BASE - 1, true), 0);
    }

    #[test]
    fn load_library_and_get_module_handle_return_mapped_bases_or_zero() {
        let (mut emu, env) = setup();
        let ret_reg = emu.arch.cc.return_reg();
        let arg0 = emu.arch.cc.arg_regs()[0];
        let arg1 = emu.arch.cc.arg_regs()[1];
        let arg2 = emu.arch.cc.arg_regs()[2];

        // LoadLibraryA("C:\\Windows\\System32\\KERNEL32.DLL") -> mapped kernel32 base
        write_cstr(&mut emu, BUF, "C:\\Windows\\System32\\KERNEL32.DLL");
        emu.write_register_u64(arg0, BUF).unwrap();
        handle_load_library_a(&mut emu, &env).unwrap();
        assert_eq!(
            emu.read_register_u64(ret_reg).unwrap(),
            crate::os::windows::ldr::module_base("kernel32.dll", true).unwrap()
        );
        assert_eq!(emu.win_last_error, 0);

        // LoadLibraryW("user32.dll") -> mapped user32 base
        write_wstr(&mut emu, BUF, "user32.dll");
        emu.write_register_u64(arg0, BUF).unwrap();
        handle_load_library_w(&mut emu, &env).unwrap();
        assert_eq!(
            emu.read_register_u64(ret_reg).unwrap(),
            crate::os::windows::ldr::module_base("user32.dll", true).unwrap()
        );
        assert_eq!(emu.win_last_error, 0);

        // LoadLibraryW("nonexistent_probe.dll") -> 0 + ERROR_MOD_NOT_FOUND
        write_wstr(&mut emu, BUF, "nonexistent_probe.dll");
        emu.write_register_u64(arg0, BUF).unwrap();
        handle_load_library_w(&mut emu, &env).unwrap();
        assert_eq!(emu.read_register_u64(ret_reg).unwrap(), 0);
        assert_eq!(emu.win_last_error, ERROR_MOD_NOT_FOUND);

        // GetModuleHandleA(NULL) -> image_base; GetModuleHandleW("ntdll") -> ntdll base
        emu.write_register_u64(arg0, 0).unwrap();
        handle_get_module_handle_a(&mut emu, &env).unwrap();
        assert_eq!(emu.read_register_u64(ret_reg).unwrap(), IMG_BASE);
        write_wstr(&mut emu, BUF, "ntdll");
        emu.write_register_u64(arg0, BUF).unwrap();
        handle_get_module_handle_w(&mut emu, &env).unwrap();
        assert_eq!(
            emu.read_register_u64(ret_reg).unwrap(),
            crate::os::windows::ldr::module_base("ntdll.dll", true).unwrap()
        );

        // GetModuleHandleExA(FROM_ADDRESS, IMG_BASE + 0x100, &out) -> TRUE + IMG_BASE
        emu.write_register_u64(arg0, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)
            .unwrap();
        emu.write_register_u64(arg1, IMG_BASE + 0x100).unwrap();
        emu.write_register_u64(arg2, OUT_PTR).unwrap();
        handle_get_module_handle_ex(&mut emu, &env, false).unwrap();
        assert_eq!(emu.read_register_u64(ret_reg).unwrap(), 1);
        let ram = emu.state.ram_space();
        let out_bytes = emu.state.read_space(ram, OUT_PTR, 8).unwrap();
        assert_eq!(u64::from_le_bytes(out_bytes.try_into().unwrap()), IMG_BASE);
    }
}

#[cfg(test)]
mod win32_unpack_support_tests {
    use super::super::seh::{STATUS_ILLEGAL_INSTRUCTION, handle_seh_return, raise_x86_32_seh_at};
    use super::super::*;
    use super::heap_realloc_tests::emulator;
    use crate::pcode::page_map::prot;

    const BUF: u64 = 0x5100_0000;

    fn setup() -> (Emulator, WindowsEnv) {
        let mut emu = emulator();
        emu.state
            .page_map
            .map_region(BUF, 0x2000, prot::RW | prot::ANON, true);
        let env = WindowsEnv::new();
        (emu, env)
    }

    fn call(emu: &mut Emulator, env: &WindowsEnv, api: &str, args: &[u64]) -> u64 {
        for (i, &val) in args.iter().enumerate() {
            let reg = emu.arch.cc.arg_regs()[i];
            emu.write_register_u64(reg, val).unwrap();
        }
        let res = env.dispatch_hle(emu, api).unwrap();
        assert!(matches!(res, HleResult::Continue));
        emu.read_register_u64(emu.arch.cc.return_reg()).unwrap()
    }

    #[test]
    fn version_registry_and_env_var_apis_report_expected_win10_defaults() {
        let (mut emu, env) = setup();
        assert_eq!(call(&mut emu, &env, "GetVersion", &[]), 10 | (19045 << 16));

        // OSVERSIONINFOEXA (cbSize = 156)
        emu.state
            .write_ram_unwatched(BUF, &156u32.to_le_bytes())
            .unwrap();
        assert_eq!(call(&mut emu, &env, "GetVersionExA", &[BUF]), 1);
        let ram = emu.state.ram_space();
        let ver = emu.state.read_space(ram, BUF, 156).unwrap();
        assert_eq!(u32::from_le_bytes(ver[4..8].try_into().unwrap()), 10);
        assert_eq!(u32::from_le_bytes(ver[12..16].try_into().unwrap()), 19045);
        assert_eq!(ver[154], 1); // VER_NT_WORKSTATION

        // RegOpenKeyA clears *phkResult and returns ERROR_FILE_NOT_FOUND (2)
        emu.state
            .write_ram_unwatched(BUF + 0x100, &0xDEAD_BEEFu64.to_le_bytes())
            .unwrap();
        assert_eq!(
            call(
                &mut emu,
                &env,
                "RegOpenKeyA",
                &[0x8000_0002, BUF, BUF + 0x100]
            ),
            2
        );
        let hk = emu.state.read_space(ram, BUF + 0x100, 8).unwrap();
        assert_eq!(u64::from_le_bytes(hk.try_into().unwrap()), 0);
        assert_eq!(call(&mut emu, &env, "RegCloseKey", &[0]), 0);

        // GetEnvironmentVariableA sets ERROR_ENVVAR_NOT_FOUND (203)
        emu.state
            .write_ram_unwatched(BUF, b"MISSING_VAR\0")
            .unwrap();
        assert_eq!(
            call(
                &mut emu,
                &env,
                "GetEnvironmentVariableA",
                &[BUF, BUF + 0x200, 64]
            ),
            0
        );
        assert_eq!(emu.win_last_error, 203);
    }

    #[test]
    fn memory_probe_string_compare_and_system_modules_work() {
        let (mut emu, env) = setup();
        assert_eq!(call(&mut emu, &env, "IsBadReadPtr", &[BUF, 16]), 0);
        assert_eq!(call(&mut emu, &env, "IsBadReadPtr", &[0, 4]), 1);
        assert_eq!(call(&mut emu, &env, "IsBadReadPtr", &[0x6F99_0000, 4]), 1);

        emu.state
            .write_ram_unwatched(BUF, b"NtOsKrNl.ExE\0")
            .unwrap();
        emu.state
            .write_ram_unwatched(BUF + 0x40, b"ntoskrnl.exe\0")
            .unwrap();
        assert_eq!(call(&mut emu, &env, "lstrcmpiA", &[BUF, BUF + 0x40]), 0);

        // NtQuerySystemInformation(SystemModuleInformation = 11)
        let mod_buf = BUF + 0x400;
        let ret_len = BUF + 0x800;
        assert_eq!(
            call(
                &mut emu,
                &env,
                "NtQuerySystemInformation",
                &[11, mod_buf, 0x400, ret_len]
            ),
            0
        );
        let ram = emu.state.ram_space();
        let count = emu.state.read_space(ram, mod_buf, 4).unwrap();
        assert_eq!(u32::from_le_bytes(count.try_into().unwrap()), 1);
        let name = emu.state.read_space(ram, mod_buf + 8 + 40, 33).unwrap();
        assert!(name.starts_with(b"\\SystemRoot\\system32\\ntoskrnl.exe"));

        // Window / directory / case helpers
        assert_eq!(call(&mut emu, &env, "GetForegroundWindow", &[]), 0);
        assert_eq!(call(&mut emu, &env, "FindWindowA", &[BUF, 0]), 0);
        emu.state
            .write_ram_unwatched(BUF + 0x80, b"AbCd\0")
            .unwrap();
        assert_eq!(call(&mut emu, &env, "CharUpperBuffA", &[BUF + 0x80, 4]), 4);
        assert_eq!(emu.state.read_space(ram, BUF + 0x80, 4).unwrap(), b"ABCD");
        assert_eq!(
            call(&mut emu, &env, "GetCurrentDirectoryA", &[64, BUF + 0x90]),
            3
        );
        assert_eq!(emu.state.read_space(ram, BUF + 0x90, 4).unwrap(), b"C:\\\0");
        assert_eq!(
            call(&mut emu, &env, "SetCurrentDirectoryA", &[BUF + 0x90]),
            1
        );
    }

    #[test]
    fn descriptor_table_userops_return_non_vm_values() {
        let (mut emu, env) = setup();
        env.dispatch_userop(&mut emu, "LocalDescriptorTableRegister", &[], 2)
            .unwrap();
        assert_eq!(emu.callother_result, 0);
        env.dispatch_userop(&mut emu, "InterruptDescriptorTableRegister", &[], 8)
            .unwrap();
        assert_eq!(emu.callother_result, 0xFFFF_F800_0000_F000);
        env.dispatch_userop(&mut emu, "GlobalDescriptorTableRegister", &[], 8)
            .unwrap();
        assert_eq!(emu.callother_result, 0xFFFF_F800_0000_E000);
    }

    #[test]
    fn x86_32_seh_dispatch_and_continue_execution_restore_context() {
        let (mut emu, env) = setup();
        // Set up a 32-bit-like TEB + SEH registration record at BUF.
        emu.fs_base = BUF;
        let seh_record = BUF + 0x200;
        let handler_va = 0x0058_1234u32;
        emu.state
            .write_ram_unwatched(emu.fs_base, &(seh_record as u32).to_le_bytes())
            .unwrap();
        emu.state
            .write_ram_unwatched(seh_record, &0xFFFF_FFFFu32.to_le_bytes())
            .unwrap();
        emu.state
            .write_ram_unwatched(seh_record + 4, &handler_va.to_le_bytes())
            .unwrap();
        let saved_esp = (BUF + 0x1000) as u32;
        emu.write_register_u64("ESP", u64::from(saved_esp)).unwrap();
        emu.write_register_u64("EAX", 0x1111_2222).unwrap();

        let target = raise_x86_32_seh_at(&mut emu, &env, STATUS_ILLEGAL_INSTRUCTION, 0x0040_1000)
            .unwrap()
            .expect("handler VA");
        assert_eq!(target, u64::from(handler_va));

        // Verify EXCEPTION_RECORD and handler args were written on stack.
        let ram = emu.state.ram_space();
        let sp = emu.read_register_u64("ESP").unwrap();
        let exc_ptr = u32::from_le_bytes(
            emu.state
                .read_space(ram, sp + 4, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        ) as u64;
        let ctx_ptr = u32::from_le_bytes(
            emu.state
                .read_space(ram, sp + 12, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        ) as u64;
        let code = u32::from_le_bytes(
            emu.state
                .read_space(ram, exc_ptr, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(code, STATUS_ILLEGAL_INSTRUCTION);

        // Simulate handler patching CONTEXT.Eip and CONTEXT.Eax and returning 0 (ExceptionContinueExecution).
        emu.state
            .write_ram_unwatched(ctx_ptr + 0xB0, &0xAABB_CCDDu32.to_le_bytes())
            .unwrap();
        emu.state
            .write_ram_unwatched(ctx_ptr + 0xB8, &0x0040_1004u32.to_le_bytes())
            .unwrap();
        emu.write_register_u64("EAX", 0).unwrap();
        let ret = handle_seh_return(&mut emu, &env).unwrap();
        assert!(matches!(ret, HleResult::JumpTo(0x0040_1004)));
        assert_eq!(emu.read_register_u64("EAX").unwrap(), 0xAABB_CCDD);
        assert_eq!(emu.read_register_u64("ESP").unwrap(), u64::from(saved_esp));
    }

    const SEH_RECORDS: u64 = BUF + 0x200;

    /// A TEB at `BUF` whose chain is `handlers`, in order, and a stack
    /// pointer to raise on.
    fn seh_chain(emu: &mut Emulator, handlers: &[u32]) {
        emu.fs_base = BUF;
        emu.state
            .write_ram_unwatched(BUF, &(SEH_RECORDS as u32).to_le_bytes())
            .unwrap();
        for (i, handler) in handlers.iter().enumerate() {
            let record = SEH_RECORDS + i as u64 * 8;
            let next = if i + 1 == handlers.len() {
                u32::MAX
            } else {
                (record + 8) as u32
            };
            emu.state
                .write_ram_unwatched(record, &next.to_le_bytes())
                .unwrap();
            emu.state
                .write_ram_unwatched(record + 4, &handler.to_le_bytes())
                .unwrap();
        }
        emu.write_register_u64("ESP", BUF + 0x1800).unwrap();
    }

    fn u32_at(emu: &mut Emulator, at: u64) -> u32 {
        let ram = emu.state.ram_space();
        u32::from_le_bytes(
            emu.state
                .read_space(ram, at, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }

    #[test]
    fn seh_continue_execution_restores_the_interrupted_flags() {
        let (mut emu, env) = setup();
        seh_chain(&mut emu, &[0x0058_1234]);
        for (flag, value) in [("CF", 1), ("ZF", 1), ("SF", 0), ("DF", 1)] {
            emu.write_register_u64(flag, value).unwrap();
        }
        raise_x86_32_seh_at(&mut emu, &env, STATUS_ILLEGAL_INSTRUCTION, 0x0040_1000)
            .unwrap()
            .expect("handler");
        let sp = emu.read_register_u64("ESP").unwrap();
        let ctx = u64::from(u32_at(&mut emu, sp + 12));
        let eflags = u32_at(&mut emu, ctx + 0xC0);
        assert_eq!(eflags & 0x4C1, 0x441, "CONTEXT.EFlags {eflags:#x}");
        // The handler's own arithmetic changes every flag.
        for (flag, value) in [("CF", 0), ("ZF", 0), ("SF", 1), ("DF", 0)] {
            emu.write_register_u64(flag, value).unwrap();
        }
        emu.write_register_u64("EAX", 0).unwrap();
        handle_seh_return(&mut emu, &env).unwrap();
        for (flag, value) in [("CF", 1), ("ZF", 1), ("SF", 0), ("DF", 1)] {
            assert_eq!(emu.read_register_u64(flag).unwrap(), value, "{flag}");
        }
    }

    #[test]
    fn seh_continue_search_reaches_the_outer_handler() {
        let (mut emu, env) = setup();
        seh_chain(&mut emu, &[0x0058_1000, 0x0058_2000]);
        let first = raise_x86_32_seh_at(&mut emu, &env, STATUS_ILLEGAL_INSTRUCTION, 0x0040_1000)
            .unwrap()
            .expect("inner handler");
        assert_eq!(first, 0x0058_1000);
        let sp = emu.read_register_u64("ESP").unwrap();
        let context = u32_at(&mut emu, sp + 12);
        // The handler returns: its return address is popped.
        emu.write_register_u64("ESP", sp + 4).unwrap();
        emu.write_register_u64("EAX", 1).unwrap(); // ExceptionContinueSearch
        let next = handle_seh_return(&mut emu, &env).expect("the outer handler");
        assert!(matches!(next, HleResult::JumpTo(0x0058_2000)));
        let sp = emu.read_register_u64("ESP").unwrap();
        assert_eq!(u32_at(&mut emu, sp + 8), (SEH_RECORDS + 8) as u32);
        assert_eq!(u32_at(&mut emu, sp + 12), context, "same CONTEXT");

        // Nothing left after the outer one.
        emu.write_register_u64("EAX", 1).unwrap();
        assert!(handle_seh_return(&mut emu, &env).is_err());
    }

    #[test]
    fn a_cyclic_seh_chain_ends() {
        let (mut emu, env) = setup();
        seh_chain(&mut emu, &[0x0058_1000]);
        // The only record names itself as the next one.
        emu.state
            .write_ram_unwatched(SEH_RECORDS, &(SEH_RECORDS as u32).to_le_bytes())
            .unwrap();
        raise_x86_32_seh_at(&mut emu, &env, STATUS_ILLEGAL_INSTRUCTION, 0x0040_1000)
            .unwrap()
            .expect("handler");
        let mut declined = 0;
        while declined < 10_000 {
            emu.write_register_u64("EAX", 1).unwrap();
            if handle_seh_return(&mut emu, &env).is_err() {
                break;
            }
            declined += 1;
        }
        assert!((1..10_000).contains(&declined), "declined {declined} times");
    }

    /// A handler may unwind instead of returning, and a guest can raise from
    /// inside a handler forever: neither may grow host memory without bound.
    #[test]
    fn pending_seh_invocations_are_bounded() {
        let (mut emu, env) = setup();
        seh_chain(&mut emu, &[0x0058_1000]);
        for _ in 0..1_000 {
            emu.write_register_u64("ESP", BUF + 0x1800).unwrap();
            raise_x86_32_seh_at(&mut emu, &env, STATUS_ILLEGAL_INSTRUCTION, 0x0040_1000)
                .unwrap()
                .expect("delivered");
        }
        let pending = env.seh_frames.lock().unwrap().len();
        assert!(pending <= 64, "{pending} pending invocations");
    }

    #[test]
    fn get_proc_address_on_a_get_module_handle_result_records_the_dll() {
        let (mut emu, env) = setup();
        emu.state
            .write_ram_unwatched(BUF, b"kernel32.dll\0")
            .unwrap();
        emu.state
            .write_ram_unwatched(BUF + 0x40, b"ExitProcess\0")
            .unwrap();
        let module = call(&mut emu, &env, "GetModuleHandleA", &[BUF]);
        let stub = call(&mut emu, &env, "GetProcAddress", &[module, BUF + 0x40]);
        assert_eq!(
            env.imports.lock().unwrap().describe(stub),
            Some((Some("kernel32.dll".to_string()), "ExitProcess".to_string()))
        );
    }

    #[test]
    fn is_bad_read_ptr_checks_the_whole_range() {
        let (mut emu, env) = setup();
        const REGION: u64 = 0x5300_0000;
        emu.state
            .page_map
            .map_region(REGION, 0x10_0000, prot::RW | prot::ANON, true);
        assert_eq!(
            call(&mut emu, &env, "IsBadReadPtr", &[REGION, 0x10_0000]),
            0
        );
        // The first MiB is readable and the page after it is not.
        for api in ["IsBadReadPtr", "IsBadWritePtr"] {
            assert_eq!(call(&mut emu, &env, api, &[REGION, 0x10_1000]), 1, "{api}");
        }
    }

    #[test]
    fn version_queries_with_an_unsupported_size_write_nothing() {
        let (mut emu, env) = setup();
        let ram = emu.state.ram_space();
        for (api, refused) in [
            ("GetVersionExA", 0),
            ("GetVersionExW", 0),
            ("RtlGetVersion", 0xC000_000D),
        ] {
            emu.state.write_ram_unwatched(BUF, &[0xAA; 0x200]).unwrap();
            emu.state
                .write_ram_unwatched(BUF, &4u32.to_le_bytes())
                .unwrap();
            assert_eq!(call(&mut emu, &env, api, &[BUF]), refused, "{api}");
            let after = emu.state.read_space(ram, BUF + 4, 0x1FC).unwrap();
            assert!(
                after.iter().all(|&b| b == 0xAA),
                "{api} wrote past the size"
            );
        }
    }

    fn read(emu: &mut Emulator, at: u64, len: usize) -> Vec<u8> {
        let ram = emu.state.ram_space();
        emu.state.read_space(ram, at, len).unwrap()
    }

    #[test]
    fn case_conversion_keeps_the_bytes_of_a_string_that_is_not_utf8() {
        let (mut emu, env) = setup();
        // Latin-1: decoded as UTF-8, 0xC9 would come back as three bytes.
        emu.state
            .write_ram_unwatched(BUF, b"CaF\xC9\0\xAA\xAA\xAA")
            .unwrap();
        assert_eq!(call(&mut emu, &env, "CharLowerA", &[BUF]), BUF);
        assert_eq!(read(&mut emu, BUF, 8), b"caf\xC9\0\xAA\xAA\xAA");
        assert_eq!(call(&mut emu, &env, "CharUpperA", &[BUF]), BUF);
        assert_eq!(read(&mut emu, BUF, 8), b"CAF\xC9\0\xAA\xAA\xAA");
    }

    #[test]
    fn case_conversion_reaches_the_end_of_a_long_string() {
        let (mut emu, env) = setup();
        let mut text = vec![b'a'; 0x1800];
        text.push(0);
        emu.state.write_ram_unwatched(BUF, &text).unwrap();
        call(&mut emu, &env, "CharUpperA", &[BUF]);
        let mut expected = vec![b'A'; 0x1800];
        expected.push(0);
        assert!(read(&mut emu, BUF, expected.len()) == expected, "cut short");
    }

    #[test]
    fn lstrcpy_and_lstrcat_copy_the_bytes_they_are_given() {
        let (mut emu, env) = setup();
        emu.state.write_ram_unwatched(BUF, b"caf\xE9\0").unwrap();
        emu.state
            .write_ram_unwatched(BUF + 0x100, &[0xAA; 16])
            .unwrap();
        call(&mut emu, &env, "lstrcpy", &[BUF + 0x100, BUF]);
        assert_eq!(read(&mut emu, BUF + 0x100, 6), b"caf\xE9\0\xAA");
        call(&mut emu, &env, "lstrcatA", &[BUF + 0x100, BUF]);
        assert_eq!(read(&mut emu, BUF + 0x100, 10), b"caf\xE9caf\xE9\0\xAA");
    }

    #[test]
    fn a_current_directory_is_read_back_byte_for_byte() {
        let (mut emu, env) = setup();
        emu.state
            .write_ram_unwatched(BUF, b"C:\\caf\xE9\0")
            .unwrap();
        assert_eq!(call(&mut emu, &env, "SetCurrentDirectoryA", &[BUF]), 1);
        assert_eq!(
            call(&mut emu, &env, "GetCurrentDirectoryA", &[64, BUF + 0x100]),
            7
        );
        assert_eq!(read(&mut emu, BUF + 0x100, 8), b"C:\\caf\xE9\0");
    }

    #[test]
    fn set_current_directory_is_read_back_and_relative_paths_are_refused() {
        let (mut emu, env) = setup();
        let ram = emu.state.ram_space();
        emu.state.write_ram_unwatched(BUF, b"D:\\work\\\0").unwrap();
        assert_eq!(call(&mut emu, &env, "SetCurrentDirectoryA", &[BUF]), 1);
        let out = BUF + 0x100;
        assert_eq!(call(&mut emu, &env, "GetCurrentDirectoryA", &[64, out]), 7);
        assert_eq!(emu.state.read_space(ram, out, 8).unwrap(), b"D:\\work\0");

        emu.state.write_ram_unwatched(BUF, b"elsewhere\0").unwrap();
        assert_eq!(call(&mut emu, &env, "SetCurrentDirectoryA", &[BUF]), 0);
        assert_eq!(
            call(&mut emu, &env, "GetCurrentDirectoryA", &[64, out]),
            7,
            "a refused change keeps the old directory"
        );
    }

    #[test]
    fn heap_set_information_succeeds_and_pops_four_stdcall_args() {
        assert_eq!(
            crate::arch::calling_convention::win32_stdcall_pop_known("HeapSetInformation"),
            Some(16)
        );
        let (mut emu, env) = setup();
        assert_eq!(call(&mut emu, &env, "HeapSetInformation", &[0, 1, 0, 0]), 1);
    }
}
