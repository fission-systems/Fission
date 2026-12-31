use super::*;
use crate::arch::ArchInfo;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

#[test]
fn stdcall32_callee_pop_bytes_matches_win32_abi_and_keeps_crt_cdecl_zero() {
    let cc = Stdcall32Cc;
    assert_eq!(cc.callee_pop_bytes("GetLastError"), 0);
    assert_eq!(cc.callee_pop_bytes("GetStdHandle"), 4);
    assert_eq!(cc.callee_pop_bytes("GetProcAddress"), 8);
    assert_eq!(cc.callee_pop_bytes("HeapAlloc"), 12);
    assert_eq!(cc.callee_pop_bytes("VirtualAlloc"), 16);
    // SetFilePointer(hFile, lDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod)
    assert_eq!(cc.callee_pop_bytes("SetFilePointer"), 16);
    assert_eq!(cc.callee_pop_bytes("SetFilePointerEx"), 20);
    assert_eq!(cc.callee_pop_bytes("WriteFile"), 20);
    assert_eq!(cc.callee_pop_bytes("CreateFileA"), 28);
    assert_eq!(cc.callee_pop_bytes("WideCharToMultiByte"), 32);
    assert_eq!(cc.callee_pop_bytes("_CustomApi@24"), 24);
    assert_eq!(cc.callee_pop_bytes("KERNEL32.dll!VirtualProtect"), 16);
    // CRT functions are cdecl on 32-bit Windows (caller cleans up)
    assert_eq!(cc.callee_pop_bytes("malloc"), 0);
    assert_eq!(cc.callee_pop_bytes("printf"), 0);
    assert_eq!(cc.callee_pop_bytes("memcpy"), 0);
}

/// `0` ("pops nothing") and "not in the table" are different answers: the
/// second is what lets the HLE refuse to guess for an API with arguments.
#[test]
fn stdcall32_table_tells_zero_bytes_from_unknown() {
    let cc = Stdcall32Cc;
    assert_eq!(win32_stdcall_pop_known("GetLastError"), Some(0));
    assert_eq!(
        win32_stdcall_pop_known("wsprintfA"),
        Some(0),
        "cdecl: the caller pops"
    );
    assert_eq!(win32_stdcall_pop_known("LocalAlloc"), Some(8));
    assert_eq!(
        win32_stdcall_pop_known("KERNEL32.dll!GlobalReAlloc"),
        Some(12)
    );
    assert_eq!(
        win32_stdcall_pop_known("_lopen"),
        Some(8),
        "the leading underscore is not part of the name"
    );
    assert_eq!(
        win32_stdcall_pop_known("_Custom@12"),
        Some(12),
        "a decorated name states its size"
    );
    assert_eq!(win32_stdcall_pop_known("GetLogicalDriveStringsA"), None);
    assert_eq!(win32_stdcall_pop_known("malloc"), None);
    assert!(cc.callee_pop_known("MulDiv"));
    assert!(!cc.callee_pop_known("GetLogicalDriveStringsA"));
    // The byte count itself is unchanged for the unknown: no pop.
    assert_eq!(cc.callee_pop_bytes("GetLogicalDriveStringsA"), 0);
    // Conventions whose callee never pops always know.
    assert!(Cdecl32Cc.callee_pop_known("GetLogicalDriveStringsA"));
    assert!(Win64Cc.callee_pop_known("GetLogicalDriveStringsA"));
}

/// An stdcall API the table does not list is refused at run time, so every
/// one the HLE implements for the unpacker states its size.
#[test]
fn stdcall32_table_lists_every_anti_analysis_api() {
    for (bytes, names) in [
        (
            0,
            &[
                "GetForegroundWindow",
                "GetVersion",
                "GetTickCount",
                "timeGetTime",
            ][..],
        ),
        (
            4,
            &[
                "CharLowerA",
                "CharUpperA",
                "GetVersionExA",
                "GetVersionExW",
                "RegCloseKey",
                "RtlGetVersion",
                "SetCurrentDirectoryA",
                "SetCurrentDirectoryW",
            ][..],
        ),
        (
            8,
            &[
                "CharLowerBuffA",
                "CharUpperBuffA",
                "CreateToolhelp32Snapshot",
                "FindWindowA",
                "FindWindowW",
                "GetCurrentDirectoryA",
                "GetCurrentDirectoryW",
                "IsBadReadPtr",
                "IsBadWritePtr",
                "Module32First",
                "Module32Next",
                "Process32First",
                "Process32Next",
                "lstrcmpiA",
                "lstrcpy",
            ][..],
        ),
        (
            12,
            &[
                "GetClassNameA",
                "GetClassNameW",
                "GetWindowTextA",
                "GetWindowTextW",
                "LoadLibraryExA",
                "LoadLibraryExW",
                "RegOpenKeyA",
                "RegOpenKeyW",
            ][..],
        ),
        (
            16,
            &["FindWindowExA", "FindWindowExW", "NtQuerySystemInformation"][..],
        ),
        (20, &["RegOpenKeyExA", "RegOpenKeyExW"][..]),
        (24, &["RegQueryValueExA", "RegQueryValueExW"][..]),
    ] {
        for name in names {
            assert_eq!(win32_stdcall_pop_known(name), Some(bytes), "{name}");
        }
    }
}

#[test]
fn from_language_id_selects_stdcall32_for_pe_and_cdecl32_for_elf() {
    let pe = LoadedBinaryBuilder::new("app.exe".into(), DataBuffer::Heap(Vec::new()))
        .format("PE")
        .build()
        .expect("pe");
    let elf = LoadedBinaryBuilder::new("app.elf".into(), DataBuffer::Heap(Vec::new()))
        .format("ELF")
        .build()
        .expect("elf");

    let win_arch = ArchInfo::from_language_id("x86:LE:32:default", Some(&pe)).unwrap();
    let elf_arch = ArchInfo::from_language_id("x86:LE:32:default", Some(&elf)).unwrap();

    assert_eq!(win_arch.cc.callee_pop_bytes("VirtualAlloc"), 16);
    assert_eq!(elf_arch.cc.callee_pop_bytes("VirtualAlloc"), 0);
}

#[cfg(test)]
mod killed_by_call_tests {
    use super::super::*;

    /// Every register an argument or the result travels in is the callee's
    /// to overwrite, under every convention that names its killed set, but
    /// for the one argument register an ABI says the callee preserves.
    #[test]
    fn a_call_kills_its_argument_and_return_registers() {
        // (convention, argument registers its ABI makes call-saved)
        let conventions: [(&dyn CallingConvention, &[&str]); 121] = [
            (&LoongArch32Cc, &[]),
            (&Sparc64Cc, &[]),
            (&Sparc32Cc, &[]),
            (&Win64Cc, &[]),
            (&SysV64Cc, &[]),
            (&Cdecl32Cc, &[]),
            (&Stdcall32Cc, &[]),
            (&Aarch64Cc, &[]),
            (&Arm32Cc, &[]),
            (&MipsO32Cc, &[]),
            (&PpcElfCc, &[]),
            (&S390xCc, &["r6"]),
            (&AlphaUnixCc, &[]),
            (&MicroBlazeCc, &[]),
            (&Nios2Cc, &[]),
            (&SuperH32Cc, &[]),
            (&RxCc, &[]),
            (&MmixCc, &[]),
            (&VaxCc, &[]),
            (&LanaiCc, &[]),
            (&XcoreCc, &[]),
            (&SbpfCc, &[]),
            (&WasmCc, &[]),
            (&EbcCc { arg_stride: 8 }, &[]),
            (&EbcCc { arg_stride: 4 }, &[]),
            (&AmdgpuCc, &[]),
            (&ArcCc, &[]),
            (&NanoMipsCc, &[]),
            (&CskyV2Cc, &[]),
            (&CskyV1Cc, &[]),
            (&BlackfinCc, &[]),
            (&Rl78Cc, &[]),
            (&PruCc, &[]),
            (&M32rCc, &[]),
            (&SpuCc, &[]),
            (&Riscv64Cc, &[]),
            (&Riscv32Cc, &[]),
            (&Mips64Cc, &[]),
            (&LoongArch64Cc, &[]),
            (&AlphaNtCc, &[]),
            (&AlphaVmsCc, &[]),
            (&Lm32Cc, &[]),
            (&EvmCc, &[]),
            (&W65816Cc, &[]),
            (&M6800Cc, &[]),
            (&Mn103Cc, &[]),
            (&Tc32Cc, &[]),
            (&VideoCore4Cc, &[]),
            (&I860Cc, &[]),
            (&RabbitCc, &[]),
            (&PdkCc, &[]),
            (&CPythonCc, &[]),
            (&LuaCc, &[]),
            (&V30mzCc, &[]),
            (&RspCc, &[]),
            (&Chip8Cc, &[]),
            (&Sm83Cc, &[]),
            (&Z80Cc, &[]),
            (&I8085Cc, &[]),
            (&V810Cc, &[]),
            (&Cdp1802Cc, &[]),
            (&Intel8008Cc, &[]),
            (&Intel4004Cc, &[]),
            (&UxnCc, &[]),
            (&Ez80AdlCc, &[]),
            (&Ez80Z80Cc, &[]),
            (&Spc700Cc, &[]),
            (&S1c88Cc, &[]),
            (&S2650Cc, &[]),
            (&Tms9900Cc, &[]),
            (&MoxieCc, &[]),
            (&ScmpCc, &[]),
            (&PicoblazeCc, &[]),
            (&VmuCc, &[]),
            (&Z8001Cc, &[]),
            (&Z8002Cc, &[]),
            (&Nec78k0Cc, &[]),
            (&Huc6280Cc, &[]),
            (&Mos6502Cc, &[]),
            (&St7Cc, &[]),
            (&Melps740Cc, &[]),
            (&Stm8Cc, &[]),
            (&KonamiCc, &[]),
            (&Z380Cc, &[]),
            (&S1c6200Cc, &[]),
            (&XavixCc, &[]),
            (&Tlcs90Cc, &[]),
            (&F2mc16Cc, &[]),
            (&Mitsubishi7700Cc, &[]),
            (&St9Cc, &[]),
            (&F8Cc, &[]),
            (&Tlcs900hCc, &[]),
            (&Upd78Cc, &[]),
            (&Upd7810Cc, &[]),
            (&Tms320c1xCc, &[]),
            (&Tlcs870Cc, &[]),
            (&PropellerCc, &[]),
            (&Propeller2Cc, &[]),
            (&S1c33Cc, &[]),
            (&H8500Cc, &[]),
            (&XaCc, &[]),
            (&SuperFxCc, &[]),
            (&S12zCc, &[]),
            (&CortusCc, &[]),
            (&EpiphanyCc, &[]),
            (&Ft32Cc, &[]),
            (&FrCc, &[]),
            (&A29kCc, &[]),
            (&NovaCc, &[]),
            (&TopSmCc, &[]),
            (&MePCc, &[]),
            (&Iq2000Cc, &[]),
            (&M88kCc, &[]),
            (&St20Cc, &[]),
            (&VisiumCc, &[]),
            (&Pdp11Cc, &[]),
            (&Upd7725Cc, &[]),
            (&ClipperCc, &[]),
            (&RompCc, &[]),
            (&Mn102Cc, &[]),
            (&Kr1878Cc, &[]),
        ];
        for (cc, preserved) in conventions {
            let killed = cc.killed_by_call();
            assert!(killed.contains(&cc.return_reg()), "{killed:?}");
            for arg in cc.arg_regs() {
                if preserved.contains(arg) {
                    continue;
                }
                assert!(killed.contains(arg), "{arg} missing from {killed:?}");
            }
        }
    }

    /// The killed sets the ABIs give: s390x preserves r6 (an argument
    /// register); Alpha's procedure value t12 (r27) and assembler temporary
    /// at (r28) are scratch; a MicroBlaze or Nios II call overwrites its
    /// link register (r15, ra).
    #[test]
    fn killed_sets_follow_their_abis() {
        assert!(!S390xCc.killed_by_call().contains(&"r6"));
        for reg in ["t12", "at"] {
            assert!(AlphaUnixCc.killed_by_call().contains(&reg), "{reg}");
        }
        assert!(MicroBlazeCc.killed_by_call().contains(&"r15"));
        assert!(Nios2Cc.killed_by_call().contains(&"ra"));
    }
}

#[cfg(test)]
mod wide_return_tests {
    use super::super::*;

    /// The pair lists the low word first, whichever register holds it: the
    /// manuals put the low word of a 64-bit integer in r0 / v0 / eax on a
    /// little-endian target and in the other register of the pair on a
    /// big-endian one (PowerPC's r3 is the high word).
    #[test]
    fn the_pair_is_ordered_low_word_first_for_the_targets_byte_order() {
        use Endianness::{Big, Little};
        assert_eq!(Cdecl32Cc.wide_return_regs(Little), Some(["eax", "edx"]));
        assert_eq!(Stdcall32Cc.wide_return_regs(Little), Some(["eax", "edx"]));
        assert_eq!(Arm32Cc.wide_return_regs(Little), Some(["r0", "r1"]));
        assert_eq!(Arm32Cc.wide_return_regs(Big), Some(["r1", "r0"]));
        assert_eq!(MipsO32Cc.wide_return_regs(Little), Some(["v0", "v1"]));
        assert_eq!(MipsO32Cc.wide_return_regs(Big), Some(["v1", "v0"]));
        assert_eq!(PpcElfCc.wide_return_regs(Big), Some(["r4", "r3"]));
        assert_eq!(PpcElfCc.wide_return_regs(Little), None);
        assert_eq!(Riscv32Cc.wide_return_regs(Little), Some(["a0", "a1"]));
        assert_eq!(Riscv32Cc.wide_return_regs(Big), Some(["a1", "a0"]));
        assert_eq!(Riscv64Cc.wide_return_regs(Little), None);
        assert_eq!(Lm32Cc.wide_return_regs(Little), Some(["r2", "r1"]));
        assert_eq!(Lm32Cc.wide_return_regs(Big), Some(["r1", "r2"]));
        assert_eq!(Mn103Cc.wide_return_regs(Little), Some(["D0", "D1"]));
        assert_eq!(Tc32Cc.wide_return_regs(Little), Some(["r0", "r1"]));
        assert_eq!(VideoCore4Cc.wide_return_regs(Little), Some(["r0", "r1"]));
        assert_eq!(I860Cc.wide_return_regs(Little), Some(["r16", "r17"]));
        assert_eq!(V30mzCc.wide_return_regs(Little), Some(["AX", "DX"]));
        assert_eq!(V810Cc.wide_return_regs(Little), Some(["r10", "r11"]));
    }

    /// A 64-bit target returns the whole value in one register; it has no pair.
    #[test]
    fn a_64_bit_convention_has_no_pair() {
        for cc in [
            &Win64Cc as &dyn CallingConvention,
            &SysV64Cc,
            &Aarch64Cc,
            &Mips64Cc,
            &LoongArch64Cc,
        ] {
            assert_eq!(cc.wide_return_regs(Endianness::Little), None);
        }
    }

    /// A 32-bit target whose convention gave no pair would let a verifier skip
    /// the second return register without saying so; every one that exists
    /// today names its pair.
    #[test]
    fn ppc64_elf_cc_uses_64bit_parameter_area_and_has_no_return_pair() {
        let be = Ppc64ElfCc::big_endian();
        let le = Ppc64ElfCc::little_endian();
        assert_eq!(be.wide_return_regs(Endianness::Big), None);
        assert_eq!(le.wide_return_regs(Endianness::Little), None);
        assert_eq!(be.stack_arg_offset(0), 0x70);
        assert_eq!(be.stack_arg_offset(1), 0x78);
        assert_eq!(le.stack_arg_offset(0), 0x60);
        assert_eq!(le.stack_arg_offset(1), 0x68);
        assert!(be.killed_by_call().contains(&"CTR"));
        assert!(!be.killed_by_call().contains(&"r2"));
    }

    #[test]
    fn every_32_bit_arch_names_its_pair() {
        use crate::arch::ArchInfo;
        for arch in [
            ArchInfo::x86_32(),
            ArchInfo::x86_32_win(),
            ArchInfo::arm32(),
            ArchInfo::mips32be(),
            ArchInfo::mips32le(),
            ArchInfo::ppc32(),
            ArchInfo::riscv32(),
            ArchInfo::lm32(true),
            ArchInfo::lm32(false),
            ArchInfo::mn103("mn10300:LE:32:default"),
            ArchInfo::tc32(),
            ArchInfo::videocore4(),
            ArchInfo::i860("i860:LE:32:XP"),
            ArchInfo::v810(),
        ] {
            assert_eq!(arch.pointer_size, 4, "{}", arch.name);
            assert!(
                arch.cc.wide_return_regs(arch.endian).is_some(),
                "{} returns a 64-bit integer in two registers but names no pair",
                arch.name
            );
        }
    }

    /// Every register of a pair is one the callee may leave holding anything.
    #[test]
    fn a_pair_is_inside_the_killed_set() {
        for (cc, endian) in [
            (&Cdecl32Cc as &dyn CallingConvention, Endianness::Little),
            (&Stdcall32Cc, Endianness::Little),
            (&Arm32Cc, Endianness::Little),
            (&MipsO32Cc, Endianness::Big),
            (&PpcElfCc, Endianness::Big),
            (&Riscv32Cc, Endianness::Little),
            (&Lm32Cc, Endianness::Little),
            (&Mn103Cc, Endianness::Little),
            (&Tc32Cc, Endianness::Little),
            (&VideoCore4Cc, Endianness::Little),
            (&I860Cc, Endianness::Little),
            (&V810Cc, Endianness::Little),
        ] {
            let killed = cc.killed_by_call();
            for reg in cc.wide_return_regs(endian).expect("a pair") {
                assert!(killed.contains(&reg), "{reg} missing from {killed:?}");
            }
        }
    }
}

#[cfg(test)]
mod cspec_parity_tests {
    use crate::arch::ArchInfo;

    fn cspec_doc(language_id: &str) -> fission_cspec::CspecDocument {
        let root = fission_cspec::apply::sleigh_languages_root();
        for compiler in ["default", "gcc", "d64"] {
            if let Some(path) =
                fission_cspec::loader::cspec_path_for_pair(&root, language_id, compiler)
                && path.exists()
            {
                return fission_cspec::CspecDocument::parse_file(&path)
                    .unwrap_or_else(|| panic!("parse cspec {path:?} for {language_id}"));
            }
        }
        panic!("no cspec for {language_id} under {root:?}");
    }

    fn integer_inputs(proto: &fission_cspec::CspecPrototype) -> Vec<String> {
        proto
            .input
            .iter()
            .filter_map(|p| match p {
                fission_cspec::CspecPentry::Register {
                    name,
                    metatype,
                    storage,
                    ..
                } if metatype.as_deref() != Some("float") && storage.is_none() => {
                    Some(name.clone())
                }
                _ => None,
            })
            .collect()
    }

    fn output_registers(proto: &fission_cspec::CspecPrototype) -> Vec<String> {
        let mut out = Vec::new();
        for p in &proto.output {
            match p {
                fission_cspec::CspecPentry::Register { name, .. } => out.push(name.clone()),
                fission_cspec::CspecPentry::OutputJoin { register_names } => {
                    out.extend(register_names.iter().cloned());
                }
                _ => {}
            }
        }
        out
    }

    /// The trait tables in this file are hand-written; every register a
    /// convention names must be one the `.cspec` default prototype passes or
    /// returns, and must be present in the emulator's `gp_regs` inventory.
    #[test]
    fn convention_tables_match_checked_in_cspecs_and_arch_inventories() {
        let cases: Vec<(ArchInfo, &str)> = vec![
            (ArchInfo::arm32(), "ARM:LE:32:v7"),
            (ArchInfo::arm32be(), "ARM:BE:32:v7"),
            (ArchInfo::riscv32(), "RISCV:LE:32:default"),
            (ArchInfo::riscv64(), "RISCV:LE:64:default"),
            (ArchInfo::mips64be(), "MIPS:BE:64:default"),
            (ArchInfo::mips64le(), "MIPS:LE:64:default"),
            (ArchInfo::loongarch64(), "Loongarch:LE:64:lp64d"),
            (ArchInfo::alpha_nt(), "21264:LE:64:nt"),
            (ArchInfo::alpha_vms(), "21264:LE:64:vms"),
            (ArchInfo::lm32(false), "lm32:LE:32:default"),
            (ArchInfo::lm32(true), "lm32:BE:32:default"),
            (ArchInfo::evm(), "EVM:BE:32:Cancun"),
            (ArchInfo::jvm(), "JVM:BE:32:default"),
            (
                ArchInfo::dalvik("Dalvik:LE:32:default"),
                "Dalvik:LE:32:default",
            ),
            (ArchInfo::w65816(), "65816:LE:16:default"),
            (
                ArchInfo::m6800("MC6800:BE:16:default"),
                "MC6800:BE:16:default",
            ),
            (
                ArchInfo::mn103("mn10300:LE:32:default"),
                "mn10300:LE:32:default",
            ),
            (ArchInfo::tc32(), "TC32:LE:32:default"),
            (ArchInfo::videocore4(), "vc4:LE:32:default"),
            (ArchInfo::i860("i860:LE:32:XP"), "i860:LE:32:XP"),
            (ArchInfo::i860("i860:LE:32:XR"), "i860:LE:32:XR"),
            (
                ArchInfo::rabbit("Rabbit2000:LE:16:default"),
                "Rabbit2000:LE:16:default",
            ),
            (ArchInfo::pdk("pdk13:LE:16:default"), "pdk13:LE:16:default"),
            (ArchInfo::cpython312(), "CPython:LE:32:3.12"),
            (ArchInfo::lua("Lua:LE:32:5.4"), "Lua:LE:32:5.4"),
            (ArchInfo::v30mz(), "V30MZ:LE:16:default"),
            (ArchInfo::n64rsp(), "RSP:BE:32:default"),
            (ArchInfo::chip8("CHIP8:BE:16:VIP"), "CHIP8:BE:16:VIP"),
            (ArchInfo::chip8("CHIP8:BE:16:SCHIP"), "CHIP8:BE:16:SCHIP"),
            (ArchInfo::sm83(), "SM83:LE:16:default"),
            (ArchInfo::z80("z80:LE:16:default"), "z80:LE:16:default"),
            (ArchInfo::i8085(), "8085:LE:16:default"),
            (ArchInfo::v810(), "V810:LE:32:default"),
            (
                ArchInfo::cdp1802("CDP1802:BE:16:default"),
                "CDP1802:BE:16:default",
            ),
            (ArchInfo::intel8008(), "8008:LE:16:default"),
            (ArchInfo::intel4004(), "4004:LE:16:default"),
            (ArchInfo::uxn(), "Uxn:BE:16:default"),
            (ArchInfo::ez80_adl(), "eZ80:LE:24:ADL"),
            (ArchInfo::ez80_z80(), "eZ80:LE:24:Z80"),
            (ArchInfo::z8("Z8:BE:16:default", false), "Z8:BE:16:default"),
            (ArchInfo::z8("Z8:BE:16:extstack", true), "Z8:BE:16:extstack"),
            (
                ArchInfo::spc700("spc700:LE:16:default"),
                "spc700:LE:16:default",
            ),
            (ArchInfo::spc700("spc700:LE:16:65816"), "spc700:LE:16:65816"),
            (ArchInfo::s1c88(), "S1C88:LE:16:default"),
            (ArchInfo::s2650(), "2650:BE:16:default"),
            (ArchInfo::tms9900(), "TMS9900:BE:16:default"),
            (ArchInfo::moxie(true), "moxie:BE:32:default"),
            (ArchInfo::moxie(false), "moxie:LE:32:default"),
            (ArchInfo::sam8("SAM8:BE:16:default"), "SAM8:BE:16:default"),
            (
                ArchInfo::sam8("SAM88RCRI:BE:16:default"),
                "SAM88RCRI:BE:16:default",
            ),
            (ArchInfo::scmp(), "SCMP:LE:16:default"),
            (
                ArchInfo::picoblaze("KCPSM3:BE:24:default"),
                "KCPSM3:BE:24:default",
            ),
            (
                ArchInfo::picoblaze("KCPSM6:BE:24:default"),
                "KCPSM6:BE:24:default",
            ),
            (ArchInfo::vmu("LC8670:LE:8:VMU"), "LC8670:LE:8:VMU"),
            (
                ArchInfo::vmu("LC8670:LE:8:VMU-dynamic"),
                "LC8670:LE:8:VMU-dynamic",
            ),
            (
                ArchInfo::z8000("Z8001:BE:32:segmented", true),
                "Z8001:BE:32:segmented",
            ),
            (
                ArchInfo::z8000("Z8002:BE:16:default", false),
                "Z8002:BE:16:default",
            ),
            (
                ArchInfo::nec78k0("78K0:LE:16:default"),
                "78K0:LE:16:default",
            ),
            (
                ArchInfo::nec78k0("78K0S:LE:16:default"),
                "78K0S:LE:16:default",
            ),
            (ArchInfo::huc6280(), "HuC6280:LE:16:default"),
            (
                ArchInfo::mos6502("6502:LE:16:default"),
                "6502:LE:16:default",
            ),
            (
                ArchInfo::mos6502("65C02:LE:16:default"),
                "65C02:LE:16:default",
            ),
            (ArchInfo::st7("ST7:BE:16:default"), "ST7:BE:16:default"),
            (ArchInfo::st7("ST72:BE:16:default"), "ST72:BE:16:default"),
            (
                ArchInfo::melps740("MELPS740:LE:16:default"),
                "MELPS740:LE:16:default",
            ),
            (
                ArchInfo::melps740("MELPS740:LE:16:muldiv"),
                "MELPS740:LE:16:muldiv",
            ),
            (
                ArchInfo::melps740("MELPS740:LE:16:wit"),
                "MELPS740:LE:16:wit",
            ),
            (
                ArchInfo::stm8("STM8:BE:24:default", 3),
                "STM8:BE:24:default",
            ),
            (
                ArchInfo::stm8("STM8:BE:16:default", 2),
                "STM8:BE:16:default",
            ),
            (ArchInfo::konami(), "KONAMI:BE:16:default"),
            (ArchInfo::z380(), "Z380:LE:32:default"),
            (ArchInfo::s1c6200(), "S1C6200:BE:16:default"),
            (ArchInfo::xavix(), "XaviX:LE:24:default"),
            (ArchInfo::tlcs90(), "TLCS90:LE:16:default"),
            (ArchInfo::f2mc16(), "F2MC:LE:24:default"),
            (
                ArchInfo::m7700("M7700:LE:24:default"),
                "M7700:LE:24:default",
            ),
            (
                ArchInfo::m7900("M7900:LE:24:default"),
                "M7900:LE:24:default",
            ),
            (ArchInfo::m7900("M7900:LE:24:DPR4"), "M7900:LE:24:DPR4"),
            (ArchInfo::st9("ST9:BE:16:default"), "ST9:BE:16:default"),
            (ArchInfo::st9("ST9:BE:24:ST9+"), "ST9:BE:24:ST9+"),
            (ArchInfo::f8("F8:BE:16:default"), "F8:BE:16:default"),
            (ArchInfo::f8("F8:BE:16:F3850"), "F8:BE:16:F3850"),
            (ArchInfo::f8("F8:BE:16:MK3870"), "F8:BE:16:MK3870"),
            (ArchInfo::f8("F8:BE:16:F3870"), "F8:BE:16:F3870"),
            (ArchInfo::f8("F8:BE:16:MK3873"), "F8:BE:16:MK3873"),
            (ArchInfo::tlcs900h(), "TLCS900H:LE:32:default"),
            (ArchInfo::upd78(), "upd78:LE:16:default"),
            (ArchInfo::upd7810(), "uPD7810:LE:16:default"),
            (
                ArchInfo::tms320c1x("TMS320C1x:BE:16:default", true),
                "TMS320C1x:BE:16:default",
            ),
            (
                ArchInfo::tms320c1x("TMS320C1x:LE:16:default", false),
                "TMS320C1x:LE:16:default",
            ),
            (
                ArchInfo::tlcs870("TLCS870:LE:16:default"),
                "TLCS870:LE:16:default",
            ),
            (
                ArchInfo::tlcs870("TLCS870C:LE:16:default"),
                "TLCS870C:LE:16:default",
            ),
            (ArchInfo::propeller(), "propeller:LE:16:default"),
            (ArchInfo::propeller2(), "propeller2:LE:32:default"),
            (
                ArchInfo::h8500("H8500:BE:24:maximum", 4),
                "H8500:BE:24:maximum",
            ),
            (
                ArchInfo::h8500("H8500:BE:16:minimum", 2),
                "H8500:BE:16:minimum",
            ),
            (ArchInfo::xa("XA:LE:24:default"), "XA:LE:24:default"),
            (ArchInfo::xa("XA:LE:24:page0"), "XA:LE:24:page0"),
            (ArchInfo::superfx(), "SuperFX:LE:24:default"),
            (ArchInfo::s12z(), "S12Z:BE:24:default"),
            (ArchInfo::cortus(), "Cortus:LE:32:APS3"),
            (ArchInfo::epiphany(), "epiphany:LE:32:default"),
            (ArchInfo::ft32(), "ft32:LE:32:default"),
            (ArchInfo::fr(), "FR:BE:32:default"),
            (ArchInfo::a29k(true), "a29k:BE:32:default"),
            (ArchInfo::a29k(false), "a29k:LE:32:default"),
            (ArchInfo::nova(), "Nova:BE:16:default"),
            (ArchInfo::topsm(), "topsm:LE:16:default"),
            (ArchInfo::mep(true), "MeP:BE:32:default"),
            (ArchInfo::mep(false), "MeP:LE:32:default"),
            (ArchInfo::iq2000(), "iq2000:BE:32:default"),
            (ArchInfo::m88k(), "88000:BE:32:default"),
            (ArchInfo::st20(), "ST20:LE:32:default"),
            (ArchInfo::visium(), "visium:BE:32:default"),
            (ArchInfo::pdp11(), "PDP-11:LE:16:default"),
            (
                ArchInfo::upd7725("uPD7725:LE:16:default"),
                "uPD7725:LE:16:default",
            ),
            (
                ArchInfo::upd7725("uPD96050:LE:16:default"),
                "uPD96050:LE:16:default",
            ),
            (ArchInfo::clipper(), "clipper:LE:32:default"),
            (ArchInfo::romp(), "ROMP:BE:32:default"),
            (ArchInfo::mn102(), "MN102:BE:24:default"),
            (ArchInfo::kr1878(), "KR1878:LE:16:default"),
            (ArchInfo::adsp218x(), "ADSP218x:BE:16:default"),
            (ArchInfo::c7x("C7x:LE:64:C7100"), "C7x:LE:64:C7100"),
            (ArchInfo::c7x("C7x:LE:64:C7120"), "C7x:LE:64:C7120"),
            (ArchInfo::c7x("C7x:LE:64:C7504"), "C7x:LE:64:C7504"),
            (ArchInfo::c7x("C7x:LE:64:C7524"), "C7x:LE:64:C7524"),
            (ArchInfo::cil(), "CIL:LE:64:default"),
            (
                ArchInfo::dsp56000("DSP56000:BE:16:default"),
                "DSP56000:BE:16:default",
            ),
            (
                ArchInfo::dsp56000("DSP56000:BE:16:DSP56156"),
                "DSP56000:BE:16:DSP56156",
            ),
            (
                ArchInfo::dsp56300("DSP56300:LE:24:default"),
                "DSP56300:LE:24:default",
            ),
            (
                ArchInfo::dsp56300("DSP56300:LE:24:modulo"),
                "DSP56300:LE:24:modulo",
            ),
            (ArchInfo::esrl(), "ESR-L:LE:20:default"),
            (ArchInfo::frv_arch(), "FRV:BE:32:default"),
            (ArchInfo::javacard(), "JavaCard:BE:16:3.1"),
            (ArchInfo::jieli(), "q32s:LE:32:default"),
            (ArchInfo::kvx("KVX:LE:64:kv3-1"), "KVX:LE:64:kv3-1"),
            (ArchInfo::kvx("KVX:LE:64:kv3-2"), "KVX:LE:64:kv3-2"),
            (
                ArchInfo::mc68hc16("68HC16:BE:24:cpu16"),
                "68HC16:BE:24:cpu16",
            ),
            (
                ArchInfo::mc68hc16("68HC16:BE:24:default"),
                "68HC16:BE:24:default",
            ),
            (ArchInfo::mc68hc16("68HC16:BE:24:JTEC"), "68HC16:BE:24:JTEC"),
            (ArchInfo::meta(), "META:LE:32:default"),
            (ArchInfo::multos(), "MULTOS:BE:16:MEL"),
            (ArchInfo::nd100(), "ND100:BE:16:default"),
            (ArchInfo::nfp(), "NFP:LE:32:ME28"),
            (
                ArchInfo::ns32000("NS32016:LE:32:default"),
                "NS32016:LE:32:default",
            ),
            (
                ArchInfo::ns32000("NS32016:LE:32:NS32532"),
                "NS32016:LE:32:NS32532",
            ),
            (ArchInfo::pic16f153xx(), "PIC-16:LE:16:PIC-16F153xx"),
            (ArchInfo::pxf(), "PXF:BE:16:NSE-100"),
            (ArchInfo::r32c(), "R32C:LE:32:default"),
            (ArchInfo::radeon_f32(true), "F32:BE:64:default"),
            (ArchInfo::radeon_f32(false), "F32:LE:64:default"),
            (ArchInfo::s1c(), "S1C17:LE:24:default"),
            (ArchInfo::s1c33(), "S1C33:LE:32:default"),
            (ArchInfo::sh5(true), "SH5:BE:64:SHmedia"),
            (ArchInfo::sh5(false), "SH5:LE:64:SHmedia"),
            (ArchInfo::sharc(), "SHARC:BE:32:214xx"),
            (ArchInfo::si4440(), "8051:BE:24:si4440"),
            (ArchInfo::starcore(), "StarCore:LE:32:SC140"),
            (ArchInfo::tilegx(), "TILEGX:LE:64:default"),
            (ArchInfo::tilepro(), "TILEPRO:LE:32:default"),
            (ArchInfo::tms320c24x(false), "TMS320c24x:LE:16:default"),
            (ArchInfo::tms320c24x(true), "TMS320c24x:BE:16:default"),
            (
                ArchInfo::tms320c2x("TMS320C2x:BE:16:default"),
                "TMS320C2x:BE:16:default",
            ),
            (
                ArchInfo::tms320c2x("TMS320C2x:LE:16:default"),
                "TMS320C2x:LE:16:default",
            ),
            (
                ArchInfo::tms320c2x("TMS320C5x:BE:16:default"),
                "TMS320C5x:BE:16:default",
            ),
            (
                ArchInfo::tms320c2x("TMS320C5x:LE:16:default"),
                "TMS320C5x:LE:16:default",
            ),
            (ArchInfo::tms320c3x(), "TMS320C3x:LE:32:default"),
            (ArchInfo::tms320c54x(), "TMS320C54x:BE:16:default"),
            (
                ArchInfo::tms34010("tms34010:LE:32:default"),
                "tms34010:LE:32:default",
            ),
            (
                ArchInfo::tms34010("tms34020:LE:32:default"),
                "tms34020:LE:32:default",
            ),
            (
                ArchInfo::teaklite("oakdsp:LE:16:default"),
                "oakdsp:LE:16:default",
            ),
            (
                ArchInfo::teaklite("oakdsp:LE:16:modulo"),
                "oakdsp:LE:16:modulo",
            ),
            (
                ArchInfo::teaklite("teak:LE:16:default"),
                "teak:LE:16:default",
            ),
            (ArchInfo::teaklite("teak:LE:16:modulo"), "teak:LE:16:modulo"),
            (ArchInfo::v60(), "V60:LE:32:default"),
            (ArchInfo::v8ignition(), "V8Ignition:LE:32:13.6"),
            (ArchInfo::we32100(), "WE32100:BE:32:default"),
            (ArchInfo::unsp(), "unsp:LE:16:default"),
            (ArchInfo::arc32(true), "ARC:BE:32:ARCompact"),
            (ArchInfo::arc32(false), "ARC:LE:32:ARCompact"),
            (ArchInfo::arc32(true), "ARC:BE:32:ARCv2"),
            (ArchInfo::arc32(false), "ARC:LE:32:ARCv2"),
            (ArchInfo::nanomips(true), "nanoMIPS:BE:32:default"),
            (ArchInfo::nanomips(false), "nanoMIPS:LE:32:default"),
        ];
        for (arch, language_id) in cases {
            let doc = cspec_doc(language_id);
            let proto = doc.default_proto.as_ref().expect("default prototype");
            let expected_inputs = integer_inputs(proto);
            assert_eq!(
                arch.cc.arg_regs(),
                expected_inputs
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice(),
                "{language_id}: arg_regs disagree with .cspec input"
            );
            let outputs = output_registers(proto);
            if !outputs.is_empty() {
                assert!(
                    outputs
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(arch.cc.return_reg())),
                    "{language_id}: return_reg {} not in .cspec outputs {outputs:?}",
                    arch.cc.return_reg()
                );
            } else if expected_inputs.is_empty() {
                // 65816/65816.cspec declares `type="unknown"` with empty input/output.
                assert_eq!(arch.cc.arg_regs(), &[] as &[&str], "{language_id}");
            }
            // Every argument/return/killed register is in the arch inventory
            // (apart from the stack pointer and return address, which ArchInfo
            // names separately).
            let inventory: Vec<String> = arch
                .gp_regs
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .chain([arch.sp_reg.to_ascii_lowercase()])
                .collect();
            let mut named: Vec<&str> = Vec::new();
            named.extend(arch.cc.arg_regs());
            named.push(arch.cc.return_reg());
            named.extend(arch.cc.killed_by_call());
            if let Some(reg) = arch.cc.return_addr_reg() {
                named.push(reg);
            }
            for reg in named {
                assert!(
                    inventory.contains(&reg.to_ascii_lowercase()),
                    "{language_id}: convention register `{reg}` missing from ArchInfo gp_regs"
                );
            }
        }
    }
}
