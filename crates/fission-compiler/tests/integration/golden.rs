//! The native backends' bytes, recorded: a change to how instructions are
//! encoded must not change them. `UPDATE_GOLDEN=1` rewrites the fixtures.

use std::fmt::Write;
use std::path::PathBuf;

use crate::common::{CONTROL_CORPUS, large_frame_program};
use crate::image::{Image, Isa};
use crate::native::object;

fn fixture(isa: Isa) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("fixtures/native_text_{}.hex", isa.target()))
}

/// `.text` of each program, one instruction per line.
fn text(isa: Isa) -> String {
    // Enough statements to push a branch past its range; more would only
    // repeat the same instructions.
    let (large, _) = large_frame_program(128);
    let mut text = String::new();
    for (name, source) in [
        ("control_corpus", CONTROL_CORPUS),
        ("large_frame", large.as_str()),
    ] {
        writeln!(text, "# {name}").expect("write to a string");
        for word in Image::text_of_object(&object(source, isa)).chunks(4) {
            for byte in word {
                write!(text, "{byte:02x}").expect("write to a string");
            }
            text.push('\n');
        }
    }
    text
}

#[test]
fn native_text_is_byte_identical_to_the_recorded_objects() {
    for isa in Isa::ALL {
        let actual = text(isa);
        let path = fixture(isa);
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(&path, &actual).expect("write fixture");
        }
        let recorded = std::fs::read_to_string(&path).expect("read fixture");
        let differs = actual
            .lines()
            .zip(recorded.lines())
            .position(|(now, then)| now != then);
        assert!(
            actual == recorded,
            "{}: {} lines, {} recorded, first difference at line {:?}",
            isa.target(),
            actual.lines().count(),
            recorded.lines().count(),
            differs.map(|line| line + 1),
        );
    }
}
