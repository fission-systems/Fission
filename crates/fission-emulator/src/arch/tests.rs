use super::*;

#[test]
fn arm32_language_byte_order_selects_the_aapcs_return_pair() {
    for (id, endian, words) in [
        (
            "ARM:LE:32:v7",
            Endianness::Little,
            [0x5566_7788_u64, 0x1122_3344],
        ),
        ("ARM:BE:32:v7", Endianness::Big, [0x1122_3344, 0x5566_7788]),
        ("ARM:BE:32:v8", Endianness::Big, [0x1122_3344, 0x5566_7788]),
    ] {
        let arch = ArchInfo::from_language_id(id, None).unwrap();
        assert_eq!(arch.endian, endian, "{id}");
        assert_eq!(arch.pointer_size, 4);
        let [low, high] = arch.cc.wide_return_regs(arch.endian).unwrap();
        let read = |reg| match reg {
            "r0" => words[0],
            "r1" => words[1],
            _ => panic!("unexpected return register {reg}"),
        };
        assert_eq!(
            (read(high) << 32) | read(low),
            0x1122_3344_5566_7788,
            "{id}"
        );
    }
}

/// Each SuperH variant keeps its own language id; SH-2E and SH4AL-DSP
/// were reported as `sh3`.
#[test]
fn superh_variants_keep_their_language_ids() {
    for (id, endian) in [
        ("sh2e:BE:32:default", Endianness::Big),
        ("sh3:LE:32:default", Endianness::Little),
        ("sh3e:BE:32:default", Endianness::Big),
        ("SH4ALDSP:LE:32:default", Endianness::Little),
        ("SH4ALDSP:BE:32:default", Endianness::Big),
    ] {
        let arch = ArchInfo::from_language_id(id, None).unwrap();
        assert_eq!(arch.name, id);
        assert_eq!(arch.endian, endian, "{id}");
    }
}

#[test]
fn hexagon_abi_registers_follow_its_cspec() {
    let arch = ArchInfo::from_language_id("Hexagon:LE:32:default", None).expect("Hexagon");
    assert_eq!(arch.pointer_size, 4);
    assert_eq!(arch.endian, Endianness::Little);
    assert_eq!(arch.pc_reg, "PC");
    assert_eq!(arch.sp_reg, "SP");
    assert_eq!(arch.cc.arg_regs(), &["R0", "R1", "R2", "R3", "R4", "R5"]);
    assert_eq!(arch.cc.return_reg(), "R0");
    assert_eq!(arch.cc.return_addr_reg(), Some("LR"));
    assert_eq!(
        arch.cc.wide_return_regs(Endianness::Little),
        Some(["R0", "R1"])
    );
}

#[test]
fn mips_conversion_overflow_follows_the_release() {
    for (lang_id, expected) in [
        ("MIPS:BE:32:default", TruncOverflow::SignedMaximum),
        ("MIPS:LE:32:micro", TruncOverflow::SignedMaximum),
        ("MIPS:LE:64:default", TruncOverflow::SignedMaximum),
        ("MIPS:BE:32:R6", TruncOverflow::SaturateSigned),
        ("MIPS:LE:64:R6", TruncOverflow::SaturateSigned),
        ("MIPS:BE:64:64-32R6addr", TruncOverflow::SaturateSigned),
    ] {
        let info = ArchInfo::from_language_id(lang_id, None).expect(lang_id);
        assert_eq!(info.trunc_overflow, expected, "{lang_id}");
    }
}

#[test]
fn from_language_id_resolves_be_and_rare_architectures() {
    for (lang_id, expected_endian, expected_ptr) in [
        ("AARCH64:BE:64:v8A", Endianness::Big, 8),
        ("ARM:BE:32:v7", Endianness::Big, 4),
        ("PowerPC:LE:64:default", Endianness::Little, 8),
        ("PowerPC:LE:32:default", Endianness::Little, 4),
        ("RISCV:LE:64:default", Endianness::Little, 8),
        ("RISCV:LE:32:default", Endianness::Little, 4),
        ("Loongarch:LE:64:lp64d", Endianness::Little, 8),
        ("Loongarch:LE:32:ilp32d", Endianness::Little, 4),
        ("MIPS:BE:64:default", Endianness::Big, 8),
        ("MIPS:LE:64:default", Endianness::Little, 8),
        ("sparc:BE:64:default", Endianness::Big, 8),
        ("sparc:BE:32:default", Endianness::Big, 4),
        ("Hexagon:LE:32:default", Endianness::Little, 4),
    ] {
        let info = ArchInfo::from_language_id(lang_id, None)
            .unwrap_or_else(|e| panic!("ArchInfo::from_language_id({lang_id}): {e}"));
        assert_eq!(info.endian, expected_endian, "{lang_id}");
        assert_eq!(info.pointer_size, expected_ptr, "{lang_id}");
        assert!(!info.cc.arg_regs().is_empty(), "{lang_id} arg_regs");
    }
}
