//! `$d` mapping symbols mark the data an ARM image keeps inside its code.
use fission_loader::loader::LoadedBinary;
use std::path::Path;

fn load(name: &str) -> LoadedBinary {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    LoadedBinary::from_file(&path).expect("load fixture")
}

#[test]
fn literal_pools_are_listed_as_data() {
    let binary = load("arm_literal_pool.elf");
    // One pool word after each of `_start` (ARM) and `thumb_fn` (Thumb).
    assert_eq!(
        binary.mapped_data_in_range(0x10000, 0x10018),
        [(0x10008, 0x1000c), (0x10010, 0x10014)]
    );
    // Only what overlaps the range asked for.
    assert_eq!(
        binary.mapped_data_in_range(0x1000c, 0x10018),
        [(0x10010, 0x10014)]
    );
    assert_eq!(binary.mapped_data_in_range(0x10000, 0x10008), []);
}

#[test]
fn a_stripped_image_marks_nothing_as_data() {
    let binary = load("arm_mixed_mode_stripped.elf");
    assert!(binary.mapped_data_ranges.is_empty());
}
