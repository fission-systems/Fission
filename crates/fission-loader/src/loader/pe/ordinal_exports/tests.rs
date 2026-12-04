use super::*;

/// A hole, an ordinal-only export and a named one, with base 100.
fn exports() -> LibraryExports {
    LibraryExports {
        file_name: "ISGDI.DLL".to_string(),
        digest: "0123456789abcdef0123456789abcdef".to_string(),
        ordinal_base: 100,
        slots: vec![
            ExportSlot::Named("imsOpen".to_string()),
            ExportSlot::Absent,
            ExportSlot::Unnamed,
        ],
    }
}

#[test]
fn an_ordinal_is_looked_up_from_the_base() {
    let exports = exports();
    assert_eq!(exports.slot(100), &ExportSlot::Named("imsOpen".to_string()));
    assert_eq!(exports.slot(101), &ExportSlot::Absent);
    assert_eq!(exports.slot(102), &ExportSlot::Unnamed);
}

#[test]
fn an_ordinal_outside_the_table_is_not_exported() {
    let exports = exports();
    assert_eq!(exports.slot(99), &ExportSlot::Absent, "below the base");
    assert_eq!(exports.slot(103), &ExportSlot::Absent, "past the table");
    assert_eq!(exports.slot(0), &ExportSlot::Absent);
}

#[test]
fn a_module_name_without_an_extension_gets_dll_and_a_path_names_nothing() {
    let names = OrdinalResolver::file_names_for;
    assert_eq!(names("ISGDI32.DLL").as_deref(), Some("ISGDI32.DLL"));
    assert_eq!(names("kernel32").as_deref(), Some("kernel32.dll"));
    assert_eq!(names("evil\\..\\x.dll"), None);
    assert_eq!(names("../x.dll"), None);
    assert_eq!(names(".."), None);
    assert_eq!(names(""), None);
}

#[test]
fn a_synthetic_importer_path_searches_no_directory() {
    // The path names no file, so there is no application directory to search
    // and a test that loads from bytes never reads the working directory.
    let resolver = OrdinalResolver::new("test.exe", &[], true, 0x8664);
    assert!(resolver.search_dirs.is_empty());
}
