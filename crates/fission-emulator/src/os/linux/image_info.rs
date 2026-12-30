//! ELF user-mode process image metadata and initial stack/auxv setup.
//!
//! Cleanroom design inspired by QEMU linux-user `struct image_info` and
//! `create_elf_tables` — no vendor code dependency.

use crate::os::linux::dynlink::{self, DynlinkInfo, DynlinkMode};
use crate::pcode::page_map::{PAGE_SIZE, page_align_up, prot};
use crate::pcode::state::MachineState;
use anyhow::{Context, Result, bail};
use fission_loader::loader::LoadedBinary;
use serde::{Deserialize, Serialize};

/// AT_* auxiliary vector keys (Linux).
pub mod at {
    pub const NULL: u64 = 0;
    pub const PHDR: u64 = 3;
    pub const PHENT: u64 = 4;
    pub const PHNUM: u64 = 5;
    pub const PAGESZ: u64 = 6;
    pub const BASE: u64 = 7;
    pub const FLAGS: u64 = 8;
    pub const ENTRY: u64 = 9;
    pub const UID: u64 = 11;
    pub const EUID: u64 = 12;
    pub const GID: u64 = 13;
    pub const EGID: u64 = 14;
    pub const HWCAP: u64 = 16;
    pub const CLKTCK: u64 = 17;
    pub const RANDOM: u64 = 25;
    pub const HWCAP2: u64 = 26;
    pub const EXECFN: u64 = 31;
    pub const SYSINFO_EHDR: u64 = 33;
}

/// Process image facts after ELF load (user-mode).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ImageInfo {
    pub load_addr: u64,
    pub entry: u64,
    /// PowerPC64 ELFv1: the TOC pointer `r2` holds at `entry`.
    #[serde(default)]
    pub entry_toc: Option<u64>,
    pub start_code: u64,
    pub end_code: u64,
    pub start_data: u64,
    pub end_data: u64,
    pub brk: u64,
    pub start_stack: u64,
    pub stack_limit: u64,
    pub phdr_addr: u64,
    pub phent: u64,
    pub phnum: u64,
    pub argc: u64,
    pub argv: u64,
    pub envc: u64,
    pub envp: u64,
    pub auxv: u64,
    pub auxv_len: u64,
    pub execfn: String,
    pub is_64bit: bool,
    #[serde(default)]
    pub big_endian: bool,
    /// PA-RISC: the stack grows toward higher addresses.
    #[serde(default)]
    pub stack_grows_up: bool,
    /// Dynamic linker scaffolding result (static / hle_got / interpreter).
    pub dynlink: DynlinkInfo,
}

/// Options for initial process stack / argv.
#[derive(Clone, Debug)]
pub struct ProcessArgs {
    pub argv: Vec<String>,
    pub envp: Vec<String>,
}

impl Default for ProcessArgs {
    fn default() -> Self {
        Self {
            argv: vec!["fission-guest".into()],
            envp: vec![
                "PATH=/usr/bin:/bin".into(),
                "HOME=/home/user".into(),
                "PWD=/".into(),
            ],
        }
    }
}

/// Default runtime load bias for position-independent (`ET_DYN`) main
/// images linked at address 0, keeping the ELF header and first segment off
/// page 0 so NULL dereferences fault.
pub const DEFAULT_PIE_BASE_64: u64 = 0x0000_5555_0000_0000;
pub const DEFAULT_PIE_BASE_32: u64 = 0x0040_0000;

/// Where a position-independent (`ET_DYN`) main image linked at address 0 is
/// mapped. A load setting: set [`MachineState::pie_placement`] before the image
/// is loaded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PiePlacement {
    /// At [`DEFAULT_PIE_BASE_64`] or [`DEFAULT_PIE_BASE_32`], as a process has
    /// it: page 0 stays unmapped, so a null dereference faults (#2952).
    #[default]
    Process,
    /// At its link-time addresses, for a run whose results are compared with
    /// values written in those addresses, as `verify` compares them with a
    /// decompiled tree (#3172).
    ///
    /// Limit: the image then starts at page 0, where the ELF header is
    /// readable. A read through a null or small pointer gives the machine and
    /// the tree the same header bytes instead of faulting, so a tree that
    /// dropped the guard on such a read can verify as equivalent when those
    /// bytes match the guarded path (bytes 8 to 15 are zero). `verify` did the
    /// same before #3093. It is weaker than leaving page 0 unmapped, where
    /// runs that fill unmapped memory read bytes that can tell the two apart.
    LinkTime,
}

/// Load bias added to ELF virtual addresses when mapping `inner` into guest
/// RAM. Only `ET_DYN` images whose link-time `image_base` is 0 receive a
/// non-zero bias, and only under [`PiePlacement::Process`]; `ET_EXEC` and
/// already-based images keep 0.
pub fn elf_load_bias(
    inner: &fission_loader::loader::LoadedBinaryInner,
    placement: PiePlacement,
) -> u64 {
    if placement == PiePlacement::LinkTime || inner.image_base != 0 {
        return 0;
    }
    let file = inner.data.as_slice();
    if file.len() < 20 || &file[..4] != b"\x7fELF" {
        return 0;
    }
    let e_type = if file[5] == 2 {
        u16::from_be_bytes([file[16], file[17]])
    } else {
        u16::from_le_bytes([file[16], file[17]])
    };
    if e_type != dynlink::ET_DYN {
        return 0;
    }
    if inner.is_64bit {
        DEFAULT_PIE_BASE_64
    } else {
        DEFAULT_PIE_BASE_32
    }
}

/// Map ELF image sections, compute brk, and build initial stack with argc/argv/envp/auxv.
///
/// Load order (mini-dynlink correctness):
/// 1. Map main `PT_LOAD`/sections into guest RAM  
/// 2. `prepare_dynlink` (shared libs + RELA/BIND_NOW on the live image)  
/// 3. Stack/auxv  
///
/// RELA must run **after** section bytes are installed; otherwise JUMP_SLOT/RELATIVE
/// writes are wiped when sections are copied in.
///
/// Returns [`ImageInfo`] and leaves `state.page_map.brk` aligned to the heap base.
pub fn load_elf_image(
    state: &mut MachineState,
    binary: &LoadedBinary,
    args: &ProcessArgs,
) -> Result<ImageInfo> {
    let inner = binary.inner();
    let is_64bit = inner.is_64bit;
    let load_bias = elf_load_bias(inner, state.pie_placement);
    let image_base = inner.image_base.wrapping_add(load_bias);

    let mut start_code = u64::MAX;
    let mut end_code = 0u64;
    let mut start_data = u64::MAX;
    let mut end_data = 0u64;
    let mut max_end = 0u64;

    // 1) Map the program headers, which is what loading an ELF means.
    //
    // The section table is an analysis product: the loader reads `.data.rel.ro`
    // and `.got` as read-only, which is a fair description of what they become
    // after relocation and a wrong one for the kernel's map. glibc's
    // `ptmalloc_init` writes through the GOT during start-up, and the page it
    // wrote to was mapped without `WRITE` -- the interpreter faulted and the
    // compiled path swallowed the store, which is how malloc came to find its
    // own structures uninitialised and call `malloc_printerr`.
    //
    // A kernel maps `PT_LOAD` segments with `p_flags`, copies `p_filesz` bytes
    // and zeroes up to `p_memsz`. Doing the same here costs forty lines of
    // header parsing and removes a whole class of "it nearly works".
    let segments = map_program_headers(state, inner, load_bias)?;
    let mapped_segments = segments.is_some();

    // 2) Sections still describe the image -- and where the program headers
    //    are unreadable (a relocatable object, a synthesised binary) they are
    //    also the only map available.
    for sec in &inner.sections {
        if sec.virtual_address == 0 || sec.virtual_size == 0 {
            continue;
        }
        let va = sec.virtual_address.wrapping_add(load_bias);
        let vsz = sec.virtual_size;
        let end = va.saturating_add(vsz);

        let mut page_prot = prot::VALID | prot::READ;
        if sec.is_writable {
            page_prot |= prot::WRITE;
        }
        if sec.is_executable {
            page_prot |= prot::EXEC;
        }
        if !sec.is_readable && !sec.is_writable && !sec.is_executable {
            page_prot |= prot::READ;
        }

        if !mapped_segments {
            if end > user_space_end(is_64bit) {
                bail!(
                    "section {} at 0x{va:X} ({vsz} bytes) does not fit the address space",
                    sec.name
                );
            }
            let size = usize::try_from(vsz).unwrap_or(usize::MAX);
            let sec_data = binary.view_bytes(sec.virtual_address, size).unwrap_or(&[]);
            state
                .load_image_range(va, vsz, sec_data)
                .with_context(|| format!("map section {} at 0x{:X}", sec.name, va))?;
            state.page_map.map_region_union(va, vsz, page_prot);
        }

        if sec.is_executable {
            start_code = start_code.min(va);
            end_code = end_code.max(end);
        } else {
            start_data = start_data.min(va);
            end_data = end_data.max(end);
        }
        max_end = max_end.max(end);

        tracing::debug!(
            "  section {} 0x{:X}..0x{:X} prot=0x{:02X}",
            sec.name,
            va,
            end,
            page_prot
        );
    }

    if start_code == u64::MAX {
        start_code = image_base;
    }
    if start_data == u64::MAX {
        start_data = end_code;
    }

    // Program break: page after highest mapped image byte. What is mapped is
    // what the program headers say, so their end counts whether or not a
    // section describes it: a binary whose section table is stripped, or
    // covers less than its segments do, had the heap start inside its image.
    let segment_end = segments.as_ref().map_or(0, |s| s.end);
    let brk_base = page_align_up(max_end.max(segment_end).max(image_base));
    state.page_map.set_brk_base(brk_base);

    // 2) Dynlink after main image is resident (RELA/JUMP_SLOT on live GOT).
    let dynlink = dynlink::prepare_dynlink(state, binary)?;
    let entry = match dynlink.mode {
        DynlinkMode::Interpreter if dynlink.interp_entry != 0 => dynlink.interp_entry,
        _ => inner.entry_point.wrapping_add(load_bias),
    };

    tracing::info!(
        "ELF image load: entry=0x{:X} base=0x{:X} 64bit={} dynlink={:?}",
        entry,
        image_base,
        is_64bit,
        dynlink.mode
    );

    // Stack region near top of user canonical space.
    let stack_size = 8 * 1024 * 1024u64; // 8 MiB
    let stack_top = if is_64bit {
        0x0000_7FFF_FFFF_F000u64
    } else {
        0xFFFF_E000u64
    };
    let stack_limit = stack_top.saturating_sub(stack_size);
    state
        .page_map
        .map_region(stack_limit, stack_size, prot::RW | prot::ANON, true);

    // Random 16 bytes for AT_RANDOM (deterministic).
    let mut random16 = [0u8; 16];
    for (i, b) in random16.iter_mut().enumerate() {
        *b = (0xA5u8).wrapping_add(i as u8).wrapping_mul(17);
    }

    let execfn = args
        .argv
        .first()
        .cloned()
        .unwrap_or_else(|| "fission-guest".into());

    // AT_PHDR / AT_PHENT / AT_PHNUM: the program header table as it sits in
    // guest memory. A static libc walks it to find its own `PT_TLS`, and the
    // dynamic loader to find everything. These were the image base and the
    // number of *sections*, so the walk read the ELF header as program
    // headers, for a count that had nothing to do with them.
    let (phdr_addr, phent, phnum) = match &segments {
        Some(s) => (s.phdr_addr.unwrap_or(image_base), s.phent, s.phnum),
        None => (image_base, if is_64bit { 56 } else { 32 }, 0),
    };

    let mut info = ImageInfo {
        load_addr: image_base,
        entry,
        // With an interpreter, `entry` is the interpreter's, not the image's.
        entry_toc: match dynlink.mode {
            DynlinkMode::Interpreter if dynlink.interp_entry != 0 => None,
            _ => binary
                .ppc64_entry_toc()
                .map(|toc| toc.wrapping_add(load_bias)),
        },
        start_code,
        end_code,
        start_data,
        end_data,
        brk: brk_base,
        start_stack: 0,
        stack_limit,
        phdr_addr,
        phent,
        phnum,
        argc: 0,
        argv: 0,
        envc: 0,
        envp: 0,
        auxv: 0,
        auxv_len: 0,
        execfn: execfn.clone(),
        is_64bit,
        big_endian: !binary.is_little_endian(),
        stack_grows_up: inner.arch_spec.starts_with("pa-risc"),
        dynlink,
    };

    let sp = create_elf_tables(state, &mut info, args, &random16)?;
    info.start_stack = sp;

    tracing::info!(
        "ELF image_info: brk=0x{:X} stack=0x{:X}..0x{:X} argc={} auxv=0x{:X}",
        info.brk,
        info.stack_limit,
        info.start_stack,
        info.argc,
        info.auxv
    );

    Ok(info)
}

/// Room for argv, envp and auxv at the bottom of an upward-growing stack.
const UPWARD_STACK_TABLES: u64 = 1024 * 1024;

/// Build argc / argv / envp / auxv on the guest stack (downward growth).
/// Returns the final SP (pointer to argc).
fn create_elf_tables(
    state: &mut MachineState,
    info: &mut ImageInfo,
    args: &ProcessArgs,
    random16: &[u8; 16],
) -> Result<u64> {
    let is64 = info.is_64bit;
    let big_endian = info.big_endian;
    let ptr_size = if is64 { 8u64 } else { 4u64 };
    let mut sp = if info.stack_grows_up {
        // The tables sit below this and the program's frames above it.
        info.stack_limit + UPWARD_STACK_TABLES
    } else if is64 {
        0x0000_7FFF_FFFF_F000u64
    } else {
        0xFFFF_E000u64
    };

    // Push string table (execfn, env, argv) — stack grows down.
    let push_bytes = |state: &mut MachineState, sp: &mut u64, data: &[u8]| -> Result<u64> {
        let len = data.len() as u64;
        *sp = sp.saturating_sub(len);
        // Align after each push for simplicity on 64-bit.
        state.write_ram_unwatched(*sp, data)?;
        Ok(*sp)
    };

    let push_cstr = |state: &mut MachineState, sp: &mut u64, s: &str| -> Result<u64> {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        push_bytes(state, sp, &bytes)
    };

    let execfn_ptr = push_cstr(state, &mut sp, &info.execfn)?;
    let random_ptr = {
        sp = sp.saturating_sub(16);
        state.write_ram_unwatched(sp, random16)?;
        sp
    };

    let mut env_ptrs = Vec::new();
    for e in args.envp.iter().rev() {
        env_ptrs.push(push_cstr(state, &mut sp, e)?);
    }
    env_ptrs.reverse();

    let mut arg_ptrs = Vec::new();
    for a in args.argv.iter().rev() {
        arg_ptrs.push(push_cstr(state, &mut sp, a)?);
    }
    arg_ptrs.reverse();

    // The strings above end at an arbitrary address.
    sp &= !0xFu64;

    let put_ptr = |state: &mut MachineState, sp: &mut u64, val: u64| -> Result<()> {
        *sp = sp.saturating_sub(ptr_size);
        let size = ptr_size as usize;
        let encoded = crate::pcode::state::encode_u64(val, size, big_endian);
        state.write_ram_unwatched(*sp, &encoded[..size])?;
        Ok(())
    };

    // auxv pairs (must end with AT_NULL).
    // AT_BASE: interpreter base when using real ld.so; else 0 for PIE-like HLE.
    // AT_ENTRY: main binary's original entry (ld.so jumps there after relocate).
    let at_base = match info.dynlink.mode {
        DynlinkMode::Interpreter => info.dynlink.interp_base,
        _ => 0,
    };
    let at_entry = if info.dynlink.main_entry != 0 {
        info.dynlink.main_entry
    } else {
        info.entry
    };
    let aux: Vec<(u64, u64)> = vec![
        (at::PHDR, info.phdr_addr),
        (at::PHENT, info.phent),
        (at::PHNUM, info.phnum),
        (at::PAGESZ, PAGE_SIZE),
        (at::BASE, at_base),
        (at::FLAGS, 0),
        (at::ENTRY, at_entry),
        (at::UID, 1000),
        (at::EUID, 1000),
        (at::GID, 1000),
        (at::EGID, 1000),
        (at::HWCAP, 0),
        (at::CLKTCK, 100),
        (at::RANDOM, random_ptr),
        (at::EXECFN, execfn_ptr),
        (at::NULL, 0),
    ];

    // The kernel aligns the pointer at which the guest finds argc, not the
    // start of the tables: every psABI lets the entry code rely on it, and
    // 32-bit ones align a `u64` variadic argument relative to it. Pad for the
    // words pushed below: auxv pairs, envp and argv with their NULLs, argc.
    let words = aux.len() * 2 + (env_ptrs.len() + 1) + (arg_ptrs.len() + 1) + 1;
    sp = sp.saturating_sub((words as u64 * ptr_size).wrapping_neg() & 0xF);

    // Push auxv in reverse so lowest address is first pair.
    for &(k, v) in aux.iter().rev() {
        put_ptr(state, &mut sp, v)?;
        put_ptr(state, &mut sp, k)?;
    }
    info.auxv = sp;
    info.auxv_len = (aux.len() as u64) * 2 * ptr_size;

    // NULL env terminator, then envp pointers (reverse push)
    put_ptr(state, &mut sp, 0)?;
    for p in env_ptrs.iter().rev() {
        put_ptr(state, &mut sp, *p)?;
    }
    info.envp = sp;
    info.envc = env_ptrs.len() as u64;

    // NULL argv terminator, then argv
    put_ptr(state, &mut sp, 0)?;
    for p in arg_ptrs.iter().rev() {
        put_ptr(state, &mut sp, *p)?;
    }
    info.argv = sp;
    info.argc = arg_ptrs.len() as u64;

    // argc
    put_ptr(state, &mut sp, info.argc)?;

    if sp < info.stack_limit {
        bail!(
            "initial stack overflow: sp=0x{:X} < limit=0x{:X}",
            sp,
            info.stack_limit
        );
    }

    Ok(sp)
}

/// Apply ImageInfo stack pointer into guest registers (RSP/ESP).
pub fn apply_stack_pointer(emu: &mut crate::core::Emulator, info: &ImageInfo) -> Result<()> {
    let sp_reg = emu.arch.sp_reg;
    // `start_stack` holds argc. A register-window ABI puts it past the
    // window save area above the (biased) %sp: glibc's sparc64 `_start` reads
    // `ldx [%sp+STACK_BIAS+22*8]` after `sub %sp, 6*8, %sp`, i.e. argc at
    // `%sp + 0x7ff + 128` on entry. Everyone else starts with sp at argc.
    let sp = info
        .start_stack
        .saturating_sub(emu.arch.cc.register_window_save_bytes())
        .saturating_sub(emu.arch.cc.stack_bias());
    if info.stack_grows_up {
        // PA-RISC (`start_thread` with an upward stack): `sp` is above the
        // tables, argc and argv arrive in `r25` and `r24`, and `r23` is zero
        // (`ELF_PLAT_INIT`). glibc's `_start` passes `r23` on as `rtld_fini`
        // and calls it at exit when it is not.
        let frame = (info.stack_limit + UPWARD_STACK_TABLES + 64).next_multiple_of(64);
        emu.write_register_u64(sp_reg, frame)?;
        emu.write_register_u64("r25", info.argc)?;
        emu.write_register_u64("r24", info.argv)?;
        emu.write_register_u64("r23", 0)?;
        return Ok(());
    }
    emu.write_register_u64(sp_reg, sp)?;
    // ABI: entry expects argc at [RSP]; we already placed it.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcode::state::MachineState;

    /// The psABIs align the argc pointer itself. Vary the word count so that
    /// every residue of the pointer tables occurs at both pointer sizes.
    #[test]
    fn argc_pointer_is_16_byte_aligned_for_any_argument_count() {
        for is_64bit in [false, true] {
            for extra in 0..4 {
                let mut state = MachineState::new();
                state
                    .page_map
                    .map_region(0x7000_0000, 0x10_0000, prot::RW, true);
                let mut info = ImageInfo {
                    stack_limit: 0x7000_0000,
                    is_64bit,
                    execfn: "test".into(),
                    ..Default::default()
                };
                let args = ProcessArgs {
                    argv: vec!["a".into(); 1 + extra],
                    envp: Vec::new(),
                };
                let sp = create_elf_tables(&mut state, &mut info, &args, &[0; 16]).unwrap();
                assert_eq!(sp % 16, 0, "is_64bit={is_64bit} argc={}", 1 + extra);
            }
        }
    }

    #[test]
    fn auxv_stack_layout_smoke() {
        // Minimal synthetic: no binary sections — just tables.
        let mut state = MachineState::new();
        state
            .page_map
            .map_region(0x7FFF_0000_0000, 0x10_0000, prot::RW, true);
        let mut info = ImageInfo {
            load_addr: 0x400000,
            entry: 0x401000,
            brk: 0x600000,
            stack_limit: 0x7FFF_0000_0000,
            phdr_addr: 0x400040,
            phent: 56,
            phnum: 3,
            is_64bit: true,
            execfn: "test".into(),
            ..Default::default()
        };
        let args = ProcessArgs {
            argv: vec!["test".into(), "--help".into()],
            envp: vec!["FOO=bar".into()],
        };
        let random = [1u8; 16];
        let sp = create_elf_tables(&mut state, &mut info, &args, &random).unwrap();
        assert!(sp >= info.stack_limit);
        assert_eq!(info.argc, 2);
        assert_ne!(info.auxv, 0);
        // argc at SP
        let bytes = state.read_space(state.ram_space(), sp, 8).unwrap();
        let argc = u64::from_le_bytes(bytes.try_into().unwrap());
        assert_eq!(argc, 2);
    }

    fn fixture() -> Vec<u8> {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/linux_x64_hello_sys.elf");
        std::fs::read(path).expect("read ELF fixture")
    }

    /// File offset of the fixture's last `PT_LOAD` program header.
    fn last_load_header(bytes: &[u8]) -> usize {
        let phoff = u64::from_le_bytes(bytes[0x20..0x28].try_into().unwrap()) as usize;
        let phnum = u16::from_le_bytes(bytes[0x38..0x3a].try_into().unwrap()) as usize;
        (0..phnum)
            .map(|i| phoff + i * 56)
            .filter(|at| u32::from_le_bytes(bytes[*at..*at + 4].try_into().unwrap()) == 1)
            .next_back()
            .expect("fixture has a PT_LOAD")
    }

    fn ram_pages(state: &MachineState) -> usize {
        state
            .spaces
            .get(&state.ram_space())
            .map_or(0, |space| space.pages.len())
    }

    /// `e_phentsize` of 1 with the table at the last byte of the file: there
    /// was room for an "entry", so its fields were read -- from past the end
    /// of the file, which is a panic. The loader accepts such a file, so this
    /// is reachable from the bytes of a sample alone.
    #[test]
    fn a_program_header_entry_too_small_to_be_one_is_not_read() {
        let mut bytes = fixture();
        let len = bytes.len() as u64;
        bytes[0x20..0x28].copy_from_slice(&(len - 1).to_le_bytes());
        bytes[0x36..0x38].copy_from_slice(&1u16.to_le_bytes());
        bytes[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        let binary = LoadedBinary::from_bytes(bytes, "crafted".into()).expect("loader accepts it");
        let mut state = MachineState::new();
        assert!(
            map_program_headers(&mut state, binary.inner(), 0)
                .unwrap()
                .is_none()
        );

        // Positive control: the untouched fixture's headers are read and its
        // segment mapped.
        let binary = LoadedBinary::from_bytes(fixture(), "fixture".into()).unwrap();
        let mut state = MachineState::new();
        assert!(
            map_program_headers(&mut state, binary.inner(), 0)
                .unwrap()
                .is_some()
        );
        assert!(state.page_map.is_mapped(binary.inner().entry_point));
    }

    /// A segment's `p_memsz` is the file's claim. One of a terabyte is a
    /// terabyte of address space -- which a kernel grants -- and not a
    /// terabyte of host memory: it was built as one buffer and stored page by
    /// page (64 MiB measured as 16,385 resident pages before this).
    #[test]
    fn a_segment_far_larger_than_its_file_bytes_costs_only_those_bytes() {
        let mut bytes = fixture();
        let header = last_load_header(&bytes);
        let vaddr = u64::from_le_bytes(bytes[header + 0x10..header + 0x18].try_into().unwrap());
        let filesz = u64::from_le_bytes(bytes[header + 0x20..header + 0x28].try_into().unwrap());
        bytes[header + 0x28..header + 0x30].copy_from_slice(&(1u64 << 40).to_le_bytes());
        let binary = LoadedBinary::from_bytes(bytes, "crafted".into()).expect("loader accepts it");
        let mut state = MachineState::new();
        assert!(
            map_program_headers(&mut state, binary.inner(), 0)
                .unwrap()
                .is_some()
        );

        // Mapped to its end, zero past the file's bytes, and resident only
        // where the file put something.
        assert!(state.page_map.is_mapped(vaddr + (1 << 40) - 1));
        let ram = state.ram_space();
        assert_eq!(
            state.read_space(ram, vaddr + (1 << 39), 16).unwrap(),
            [0u8; 16]
        );
        assert!(
            (ram_pages(&state) as u64) <= filesz / PAGE_SIZE + 2,
            "{} pages resident for {filesz} file bytes",
            ram_pages(&state)
        );
        // Positive control: the file's own bytes are there.
        assert_ne!(
            state.read_space(ram, vaddr, filesz as usize).unwrap(),
            vec![0u8; filesz as usize]
        );
    }

    /// The heap starts after the image the program headers map, whatever the
    /// section table covers. Here a binary that has a section table gets a
    /// segment larger in memory than any section says -- the shape of a
    /// stripped or hand-linked binary whose `.bss` no section describes --
    /// and the break was placed inside it.
    ///
    /// (A binary with *no* section table is not the case: the loader
    /// synthesises sections from its segments, so their end is already
    /// right.)
    #[test]
    fn the_program_break_starts_after_the_segments_not_the_sections() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_static_printf_malloc.elf");
        let mut bytes = std::fs::read(path).expect("read ELF fixture");
        let header = last_load_header(&bytes);
        let vaddr = u64::from_le_bytes(bytes[header + 0x10..header + 0x18].try_into().unwrap());
        let memsz = 0x40_0000u64;
        bytes[header + 0x28..header + 0x30].copy_from_slice(&memsz.to_le_bytes());
        let binary = LoadedBinary::from_bytes(bytes, "crafted".into()).expect("loader accepts it");
        assert!(
            binary
                .inner()
                .sections
                .iter()
                .all(|s| s.virtual_address + s.virtual_size < vaddr + memsz),
            "the sections end before the segment does"
        );
        let mut state = MachineState::new();
        let info = load_elf_image(&mut state, &binary, &ProcessArgs::default()).unwrap();
        assert!(
            info.brk >= vaddr + memsz,
            "brk 0x{:X} is inside the segment ending at 0x{:X}",
            info.brk,
            vaddr + memsz
        );
        assert!(state.page_map.is_mapped(vaddr + memsz - 1));
    }

    /// And one that does not fit the address space at all is an error.
    #[test]
    fn a_segment_that_does_not_fit_the_address_space_is_refused() {
        for memsz in [1u64 << 47, u64::MAX] {
            let mut bytes = fixture();
            let header = last_load_header(&bytes);
            bytes[header + 0x28..header + 0x30].copy_from_slice(&memsz.to_le_bytes());
            let binary =
                LoadedBinary::from_bytes(bytes, "crafted".into()).expect("loader accepts it");
            let mut state = MachineState::new();
            let error = load_elf_image(&mut state, &binary, &ProcessArgs::default())
                .expect_err("a segment larger than the address space");
            assert!(
                format!("{error:#}").contains("does not fit the address space"),
                "{error:#}"
            );
            assert_eq!(ram_pages(&state), 0, "nothing was stored");
        }
    }

    #[test]
    fn pie_elf_loads_at_nonzero_base_leaving_page_zero_unmapped() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/linux_hle_guard.elf");
        let bytes = std::fs::read(path).expect("read PIE ELF fixture");
        let binary = LoadedBinary::from_bytes(bytes, "pie".into()).expect("load PIE fixture");
        assert_eq!(binary.inner().image_base, 0);
        let bias = elf_load_bias(binary.inner(), PiePlacement::Process);
        assert_eq!(bias, DEFAULT_PIE_BASE_64);

        let mut state = MachineState::new();
        let info = load_elf_image(&mut state, &binary, &ProcessArgs::default()).unwrap();
        assert_eq!(info.load_addr, bias);
        assert_eq!(info.entry, binary.inner().entry_point + bias);
        assert!(!state.page_map.is_mapped(0), "page 0 must stay unmapped");
        assert!(
            state.page_map.is_mapped(info.entry),
            "biased entry must be mapped"
        );
        assert_eq!(info.phdr_addr, bias + 0x40);
    }
}

/// One past the highest address a user-mode image may occupy.
fn user_space_end(is_64bit: bool) -> u64 {
    if is_64bit { 1 << 47 } else { 1 << 32 }
}

/// What mapping the program headers established.
struct LoadedSegments {
    /// One past the highest address any `PT_LOAD` occupies.
    end: u64,
    /// Where the program header table is in guest memory, when a segment
    /// holds it.
    phdr_addr: Option<u64>,
    /// `e_phentsize` and `e_phnum`.
    phent: u64,
    phnum: u64,
}

/// Map every `PT_LOAD`, the way a kernel does. `None` when there are no
/// readable program headers or none of them loads anything.
///
/// Reads the program headers straight out of the file bytes rather than going
/// through the loader's section view, because the two answer different
/// questions: sections say what the bytes *are*, program headers say how they
/// are placed and what may be done to them.
fn map_program_headers(
    state: &mut MachineState,
    inner: &fission_loader::loader::LoadedBinaryInner,
    load_bias: u64,
) -> Result<Option<LoadedSegments>> {
    let file = inner.data.as_slice();
    if file.len() < 64 || &file[..4] != b"\x7fELF" {
        return Ok(None);
    }
    let is_64 = file[4] == 2;
    let little = file[5] != 2;

    let u16_at = |off: usize| -> u16 {
        let b = [file[off], file[off + 1]];
        if little {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let u32_at = |off: usize| -> u32 {
        let b: [u8; 4] = file[off..off + 4].try_into().unwrap_or_default();
        if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let u64_at = |off: usize| -> u64 {
        let b: [u8; 8] = file[off..off + 8].try_into().unwrap_or_default();
        if little {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        }
    };

    let (phoff, phentsize, phnum) = if is_64 {
        (
            u64_at(0x20) as usize,
            u16_at(0x36) as usize,
            u16_at(0x38) as usize,
        )
    } else {
        (
            u32_at(0x1C) as usize,
            u16_at(0x2A) as usize,
            u16_at(0x2C) as usize,
        )
    };
    // An entry shorter than a program header is not one. The table was only
    // required to have room for `e_phentsize` bytes per entry, so a crafted
    // `e_phentsize` of 1 at the end of the file passed that and the header's
    // fields were then read from past it.
    let header_size = if is_64 { 56 } else { 32 };
    if phoff == 0 || phentsize < header_size || phnum == 0 {
        return Ok(None);
    }

    const PT_LOAD: u32 = 1;
    const PT_PHDR: u32 = 6;
    const PF_X: u32 = 1;
    const PF_W: u32 = 2;
    const PF_R: u32 = 4;

    let mut mapped = false;
    let mut end_of_image = 0u64;
    // Where the table is in memory: `PT_PHDR` says so outright; without one
    // it is wherever the segment that contains the table's file bytes puts
    // them.
    let mut phdr_addr = None;
    let table_end = phoff.saturating_add(phnum.saturating_mul(phentsize));
    for i in 0..phnum {
        let base = match phoff.checked_add(i.saturating_mul(phentsize)) {
            Some(b)
                if b.checked_add(header_size)
                    .is_some_and(|end| end <= file.len()) =>
            {
                b
            }
            _ => break,
        };
        let (p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) = if is_64 {
            (
                u32_at(base),
                u32_at(base + 4),
                u64_at(base + 0x08) as usize,
                u64_at(base + 0x10),
                u64_at(base + 0x20) as usize,
                u64_at(base + 0x28),
            )
        } else {
            (
                u32_at(base),
                u32_at(base + 24),
                u32_at(base + 4) as usize,
                u64::from(u32_at(base + 8)),
                u32_at(base + 16) as usize,
                u64::from(u32_at(base + 20)),
            )
        };
        let p_vaddr = p_vaddr
            .checked_add(load_bias)
            .filter(|va| *va <= user_space_end(is_64))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "PT_LOAD at 0x{p_vaddr:X} with bias 0x{load_bias:X} does not fit the address space"
                )
            })?;
        if p_type == PT_PHDR {
            phdr_addr = Some(p_vaddr);
        }
        if p_type != PT_LOAD || p_memsz == 0 {
            continue;
        }
        if phdr_addr.is_none()
            && p_offset <= phoff
            && table_end <= p_offset.saturating_add(p_filesz)
        {
            phdr_addr = Some(p_vaddr.wrapping_add((phoff - p_offset) as u64));
        }

        let mut page_prot = prot::VALID;
        if p_flags & PF_R != 0 {
            page_prot |= prot::READ;
        }
        if p_flags & PF_W != 0 {
            page_prot |= prot::WRITE;
        }
        if p_flags & PF_X != 0 {
            page_prot |= prot::EXEC;
        }
        // A segment with no read bit is still readable in practice on every
        // architecture this runs on, and refusing the fetch would be a fault
        // the hardware does not raise.
        if page_prot & (prot::READ | prot::WRITE | prot::EXEC) == 0 {
            page_prot |= prot::READ;
        }
        // `p_memsz` is the file's claim about how much address space the
        // segment takes, and nothing had checked it: it was mapped a page at
        // a time and then built as one host buffer, whatever it said.
        let Some(end) = p_vaddr
            .checked_add(p_memsz)
            .filter(|end| *end <= user_space_end(is_64))
        else {
            bail!("PT_LOAD at 0x{p_vaddr:X} ({p_memsz} bytes) does not fit the address space");
        };
        state
            .page_map
            .map_region(p_vaddr, p_memsz, page_prot, false);

        // `p_filesz` bytes from the file, then zeroes to `p_memsz` -- that
        // difference is `.bss`, which has no bytes to copy and must still be
        // there and zero.
        let avail = file.len().saturating_sub(p_offset);
        let take = p_filesz.min(avail);
        let bytes = if take > 0 {
            &file[p_offset..p_offset + take]
        } else {
            &[]
        };
        state
            .load_image_range(p_vaddr, p_memsz, bytes)
            .with_context(|| format!("map PT_LOAD at 0x{p_vaddr:X}"))?;
        tracing::debug!("PT_LOAD 0x{p_vaddr:X}..0x{end:X} prot=0x{page_prot:02X}");
        mapped = true;
        end_of_image = end_of_image.max(end);
    }
    Ok(mapped.then_some(LoadedSegments {
        end: end_of_image,
        phdr_addr,
        phent: phentsize as u64,
        phnum: phnum as u64,
    }))
}
