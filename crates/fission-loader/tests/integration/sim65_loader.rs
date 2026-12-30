//! cc65 `sim65` images: a 12-byte header and one block at its load address.

use fission_loader::loader::LoadedBinary;

/// `LDA #$2A; RTS` loaded and entered at `$0200`, as `ld65 -t sim6502` lays it out.
fn image(cpu: u8) -> Vec<u8> {
    let mut bytes = b"sim65".to_vec();
    bytes.extend([2, cpu, 0x00, 0x00, 0x02, 0x00, 0x02]);
    bytes.extend([0xa9, 0x2a, 0x60]);
    bytes
}

#[test]
fn a_sim65_image_is_not_taken_for_another_format() {
    for (cpu, language) in [(0, "6502:LE:16:default"), (1, "65C02:LE:16:default")] {
        let binary = LoadedBinary::from_bytes(image(cpu), "a.bin".to_string()).expect("load");
        assert_eq!(binary.format, "sim65");
        assert_eq!(binary.sleigh_language_id(), Some(language));
        assert_eq!((binary.image_base, binary.entry_point), (0x200, 0x200));
        assert_eq!(binary.view_bytes(0x200, 3), Some(&[0xa9, 0x2a, 0x60][..]));
    }
}

#[test]
fn a_sim65_image_with_an_unknown_cpu_or_a_stray_reset_is_refused() {
    let error = LoadedBinary::from_bytes(image(7), "a.bin".to_string()).expect_err("cpu");
    assert!(format!("{error}").contains("UnsupportedFormat"), "{error}");
    let mut stray = image(0);
    stray[11] = 0x90;
    let error = LoadedBinary::from_bytes(stray, "a.bin".to_string()).expect_err("reset");
    assert!(format!("{error}").contains("SectionOutOfBounds"), "{error}");
}
