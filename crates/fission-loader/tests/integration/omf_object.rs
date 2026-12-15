//! OMF-86 objects (NASM `-f obj`). Layout and symbol offsets are NASM's
//! listing; the patched bytes were checked with `ndisasm`
//! (`tests/fixtures/omf/README.md`).

use fission_loader::loader::LoadedBinary;
use std::path::Path;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/omf")
            .join(name),
    )
    .expect("read fixture")
}

fn section_bytes<'a>(binary: &'a LoadedBinary, name: &str) -> &'a [u8] {
    let s = binary.sections.iter().find(|s| s.name == name).expect(name);
    &binary.data.as_slice()[s.file_offset as usize..(s.file_offset + s.file_size) as usize]
}

#[test]
fn a_16_bit_object_loads_as_real_mode_with_its_fixups_applied() {
    let binary = LoadedBinary::from_bytes(fixture("t16.obj"), "t16.obj".into()).expect("load");
    assert_eq!(binary.format, "OMF");
    assert_eq!(binary.arch_spec, "x86:LE:16:Real Mode");
    // Listing: _TEXT is 0x11 bytes, _DATA 8; `start16` and `msg` are public at 0.
    let text = binary.sections.iter().find(|s| s.name == "_TEXT").unwrap();
    let data = binary.sections.iter().find(|s| s.name == "_DATA").unwrap();
    assert_eq!((text.virtual_size, data.virtual_size), (0x11, 8));
    assert!(text.is_executable && !data.is_executable);
    assert_eq!(
        binary
            .global_symbols
            .get(&text.virtual_address)
            .map(String::as_str),
        Some("start16")
    );
    assert_eq!(
        binary
            .global_symbols
            .get(&data.virtual_address)
            .map(String::as_str),
        Some("msg")
    );
    let ext = binary
        .functions
        .iter()
        .find(|f| f.name == "ext_func")
        .unwrap();
    assert!(ext.is_import);
    // ndisasm over the patched bytes:
    //   mov ax,0x102 (paragraph of _DATA)   mov dx,0x0 (msg in its segment)
    //   call 0x1030 (ext_func's slot)       mov bx,0x1040 (ext_data's slot)
    assert_eq!(
        section_bytes(&binary, "_TEXT"),
        &[
            0xb8, 0x02, 0x01, 0x8e, 0xd8, 0xba, 0x00, 0x00, 0xe8, 0x25, 0x00, 0xeb, 0x03, 0xbb,
            0x40, 0x10, 0xc3
        ]
    );
    assert_eq!(ext.address, 0x1030);
    assert_eq!(
        binary.relocation_symbols.get(&0x1009).map(String::as_str),
        Some("ext_func")
    );
    // The listing's data: `hello`, NUL, and `dw 0`.
    assert_eq!(section_bytes(&binary, "_DATA"), b"hello\0\0\0");
}

#[test]
fn a_32_bit_object_is_flat_and_its_pointers_are_linear_addresses() {
    let binary = LoadedBinary::from_bytes(fixture("t32.obj"), "t32.obj".into()).expect("load");
    assert_eq!(binary.arch_spec, "x86:LE:32:default");
    // ndisasm: push dword 0x1020; call 0x1030; ...; mov eax,[0x1024]
    assert_eq!(
        section_bytes(&binary, "_TEXT"),
        &[
            0x68, 0x20, 0x10, 0, 0, 0xe8, 0x26, 0, 0, 0, 0x83, 0xc4, 0x04, 0xa1, 0x24, 0x10, 0, 0,
            0xc3
        ]
    );
    // Listing: `table: dd start32, 0x11223344, table` -> 0x1000, 0x11223344, 0x1020.
    assert_eq!(
        section_bytes(&binary, "_DATA"),
        &[0x00, 0x10, 0, 0, 0x44, 0x33, 0x22, 0x11, 0x20, 0x10, 0, 0]
    );
}

#[test]
fn a_damaged_object_is_malformed_never_a_panic() {
    let bytes = fixture("t16.obj");
    for cut in 0..bytes.len() {
        let _ = LoadedBinary::from_bytes(bytes[..cut].to_vec(), "t.obj".into());
    }
    // A flipped byte in each record body must not panic either.
    for at in 0..bytes.len() {
        let mut damaged = bytes.clone();
        damaged[at] ^= 0xff;
        let _ = LoadedBinary::from_bytes(damaged, "t.obj".into());
    }
}
