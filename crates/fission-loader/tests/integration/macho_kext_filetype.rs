//! A Mach-O whose filetype is `MH_KEXT_BUNDLE` takes the ordinary Mach-O path:
//! symbols, imports and no entry point. The fixture is a linked bundle with its
//! filetype patched, **not a real kext** (see `tests/fixtures/macho/README.md`),
//! so this is mechanical evidence about the filetype only.

use fission_loader::loader::LoadedBinary;
use std::path::Path;

#[test]
fn a_kext_filetype_loads_with_the_symbols_llvm_nm_lists() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/macho/kext_like_x86_64.kext");
    let bytes = std::fs::read(&path).expect("read fixture");
    assert_eq!(
        u32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        0xb,
        "MH_KEXT_BUNDLE"
    );
    let binary = LoadedBinary::from_bytes(bytes, "k.kext".into()).expect("load kext-like");
    let defined = |name: &str| {
        binary
            .functions
            .iter()
            .find(|f| f.name == name && !f.is_import)
            .map(|f| (f.address, f.is_export))
    };
    // `llvm-nm -m`: `_kext_start` at 0x480 and `_kext_stop` at 0x4c0, external.
    assert_eq!(defined("kext_start"), Some((0x480, true)));
    assert_eq!(defined("kext_stop"), Some((0x4c0, true)));
    assert!(
        binary
            .functions
            .iter()
            .any(|f| f.name == "ext_helper" && f.is_import),
        "the undefined external is an import"
    );
    assert_eq!(binary.entry_point, 0, "a kext has no LC_MAIN");
}
