//! The files loading a program reads besides the program itself.

use std::path::Path;

use fission_loader::loader::{LoadedBinary, companions};

#[test]
fn a_pe_with_a_codeview_record_names_the_pdb_it_looks_for() {
    let exe = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/fixtures/x64_pdb_struct_test.exe"
    );
    let binary = LoadedBinary::from_file(exe).expect("load the fixture");
    let found = companions::candidates(&binary);
    assert!(
        found.contains(&Path::new(exe).with_extension("pdb")),
        "{found:?}"
    );
}
