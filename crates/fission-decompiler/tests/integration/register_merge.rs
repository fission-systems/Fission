//! A register that two paths leave with different values is printed as one
//! variable that holds all of what is read of it afterwards.

use fission_core::architecture::BinaryLoadSpec;
use fission_decompiler::{RustSleighDecompileConfig, decompile_with_rust_sleigh};
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

const BASE: u64 = 0x1000;

/// ```text
///     mov  x19, x0
///     tbnz w23, #31, 1f
///     bl   3f
/// 1:  mov  x0, #-9
///     tbnz w0, #4, 2f
///     ldr  x0, [x20, #8]
/// 2:  str  w23, [x19, #16]
///     str  x0, [x19, #24]
///     ret
/// 3:  ret
/// ```
const STORES_A_MERGED_X0: [u32; 10] = [
    0xaa00_03f3,
    0x37f8_0057,
    0x9400_0007,
    0x9280_0100,
    0x3720_0040,
    0xf940_0680,
    0xb900_1277,
    0xf900_0e60,
    0xd65f_03c0,
    0xd65f_03c0,
];

fn decompile_a64(words: &[u32]) -> String {
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let size = code.len() as u64;
    let binary = LoadedBinaryBuilder::new("merge.elf".to_string(), DataBuffer::Heap(code))
        .format("ELF")
        .is_64bit(true)
        .entry_point(BASE)
        .load_spec(BinaryLoadSpec::new(
            "ELF",
            BASE,
            "AARCH64:LE:64:v8A",
            "default",
            "test",
        ))
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: BASE,
            virtual_size: size,
            file_offset: 0,
            file_size: size,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("fixture");
    let config = RustSleighDecompileConfig::cli_defaults();
    decompile_with_rust_sleigh(&binary, BASE, "f", &config, None, None)
        .expect("decompile")
        .code
}

/// `tbnz` reads `w0`, so SSA follows the halves of `x0` apart. The store takes
/// both: the low one, zero-extended, is 4294967287 and not the -9 it writes.
#[test]
fn a_store_of_a_merged_register_keeps_its_high_half() {
    let code = decompile_a64(&STORES_A_MERGED_X0);
    assert!(code.contains("-9"), "{code}");
    for low_half in ["4294967287", "0xfffffff7", "(uint)", "(unsigned int)"] {
        assert!(!code.contains(low_half), "{low_half}: {code}");
    }
}
