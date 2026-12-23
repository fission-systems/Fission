//! FPK3 images answer like the generation they were built from.

use std::path::{Path, PathBuf};

use fission_kb::fpk3::writer::{WriterOptions, write_generation};
use fission_knowledge::{FissionKnowledge, KnowledgeSource, c_consumer_context};
use fission_util::tempdir::{TempDir, tempdir};

/// The function in the mini FKB generation with `operand` in its relocation
/// slot. It is long enough outside that slot for its bytes to identify it.
fn mini_function(operand: [u8; 4]) -> Vec<u8> {
    [
        &[0x55, 0x48, 0x89, 0xE5, 0xB8][..],
        &operand,
        &[0x83, 0xC0, 0x01].repeat(9),
        &[0x5D, 0xC3],
    ]
    .concat()
}

fn generation() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mini-generation")
}

/// An image of the test generation, and its root digest.
fn image() -> (TempDir, PathBuf, String) {
    let written = write_generation(&generation(), &WriterOptions::default()).unwrap();
    let directory = tempdir().unwrap();
    let path = directory.path().join("mini.fpk3");
    std::fs::write(&path, &written.bytes).unwrap();
    let root = written.root_sha256.iter().map(|b| format!("{b:02x}"));
    (directory, path, root.collect())
}

fn source(path: &Path, image_root: Option<&str>) -> KnowledgeSource {
    KnowledgeSource {
        path: path.to_owned(),
        image_root: image_root.map(str::to_owned),
    }
}

#[test]
fn images_answer_like_their_generation() {
    let (_directory, path, root) = image();
    let context = c_consumer_context();
    let expected = FissionKnowledge::open(&generation()).unwrap();
    for image_root in [None, Some(root.as_str())] {
        let actual = source(&path, image_root).open().unwrap();

        let code = mini_function([0x2A, 0x00, 0x00, 0x00]);
        let linked = mini_function([0x3C, 0x12, 0x00, 0x00]);
        let mut other = code.clone();
        other[0] = 0;
        for (code, matches) in [(code, 1), (linked, 1), (other, 0)] {
            let identified = actual.identify_function_bytes(&code, &context).unwrap();
            assert_eq!(identified.len(), matches);
            assert_eq!(
                identified,
                expected.identify_function_bytes(&code, &context).unwrap()
            );
        }

        let layout = actual.resolve_type("mini_struct", &context).unwrap();
        assert!(layout.is_some());
        assert_eq!(
            layout,
            expected.resolve_type("mini_struct", &context).unwrap()
        );
        let prototype = actual.resolve_prototype("mini_add", &context).unwrap();
        assert!(prototype.is_some());
        assert_eq!(
            prototype,
            expected.resolve_prototype("mini_add", &context).unwrap()
        );
        let aggregates = actual.resolve_aggregates(&context).unwrap();
        assert_eq!(aggregates.len(), 1);
        assert_eq!(aggregates, expected.resolve_aggregates(&context).unwrap());
    }
}

#[test]
fn an_image_with_another_root_is_refused() {
    let (_directory, path, root) = image();
    let other = root.replace(|c: char| c != '0', "0");
    for image_root in [other.as_str(), "not a digest", ""] {
        assert!(source(&path, Some(image_root)).open().is_err());
    }
}

#[test]
fn a_changed_image_is_refused_without_a_root() {
    let (_directory, path, _root) = image();
    let mut bytes = std::fs::read(&path).unwrap();
    let middle = bytes.len() / 2;
    let position = (middle..bytes.len()).find(|&at| bytes[at] != 0).unwrap();
    bytes[position] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    assert!(source(&path, None).open().is_err());
}

#[test]
fn a_root_cannot_be_checked_against_a_directory() {
    let root = "0".repeat(64);
    assert!(source(&generation(), Some(&root)).open().is_err());
    assert!(source(&generation(), None).open().is_ok());
}
