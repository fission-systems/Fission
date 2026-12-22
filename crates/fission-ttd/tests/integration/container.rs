//! Public-API tests for the `.fisstrace` container and the manifest section.

use std::path::PathBuf;

use fission_ttd::trace::{
    DecodeError, DynlinkManifest, FORMAT_VERSION, HostFileIdentity, LaunchManifest,
    LibraryIdentity, TAG_MANIFEST, Trace, TraceError, TraceView, TraceWriter, write_atomic,
};

fn manifest() -> LaunchManifest {
    LaunchManifest {
        binary_hash: "main".into(),
        arch: "x86-64".into(),
        dynlink: Some(DynlinkManifest {
            mode: "interpreter".into(),
            host_interpreter_requested: true,
            lazy_bind: true,
            interpreter: Some(HostFileIdentity {
                path: PathBuf::from("/lib/ld.so"),
                blake3: "ld".into(),
            }),
            libraries: vec![LibraryIdentity {
                soname: "libc.so.6".into(),
                file: HostFileIdentity {
                    path: PathBuf::from("/lib/libc.so.6"),
                    blake3: "c".into(),
                },
                base: 0x7000_0000,
            }],
        }),
    }
}

fn sample() -> Vec<u8> {
    let mut w = TraceWriter::new();
    w.section(TAG_MANIFEST, &manifest().encode());
    w.section(*b"XTRA", b"later slice");
    w.finish()
}

#[test]
fn a_written_trace_reads_back_with_its_sections_in_order() {
    let trace = Trace::read(&sample()).expect("read");
    assert_eq!(trace.version, FORMAT_VERSION);
    let tags: Vec<_> = trace.sections().map(|(t, _)| t).collect();
    assert_eq!(tags, vec![TAG_MANIFEST, *b"XTRA"]);
    let decoded = LaunchManifest::decode(trace.section(TAG_MANIFEST).unwrap()).expect("decode");
    assert_eq!(decoded, manifest());
    // Unknown sections are kept, not rejected.
    assert_eq!(trace.section(*b"XTRA").unwrap(), b"later slice");
}

#[test]
fn borrowed_trace_payloads_alias_the_input() {
    let bytes = sample();
    let view = TraceView::read_view(&bytes).unwrap();
    let owned = Trace::read(&bytes).unwrap();
    assert_eq!(view.version, owned.version);
    assert!(view.sections().eq(owned.sections()));
    let payload = view.section(TAG_MANIFEST).unwrap();
    assert_eq!(payload.as_ptr(), bytes[24..].as_ptr());
    let extra_offset = 24 + payload.len() + 16;
    assert_eq!(
        view.section(*b"XTRA").unwrap().as_ptr(),
        bytes[extra_offset..].as_ptr()
    );
}

#[test]
fn borrowed_trace_rejects_the_same_corruption_as_owned() {
    let bytes = sample();
    for cut in 0..bytes.len() {
        assert_eq!(
            TraceView::read_view(&bytes[..cut]).unwrap_err(),
            Trace::read(&bytes[..cut]).unwrap_err()
        );
    }
    for at in 12..bytes.len() {
        let mut bad = bytes.clone();
        bad[at] ^= 0x40;
        assert_eq!(
            TraceView::read_view(&bad).unwrap_err(),
            Trace::read(&bad).unwrap_err()
        );
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert_eq!(
        TraceView::read_view(&trailing).unwrap_err(),
        Trace::read(&trailing).unwrap_err()
    );
}

#[test]
fn borrowed_trace_preserves_empty_and_duplicate_sections() {
    let mut writer = TraceWriter::new();
    writer
        .section(*b"ZERO", b"")
        .section(*b"DUPE", b"a")
        .section(*b"DUPE", b"b");
    let bytes = writer.finish();
    let view = TraceView::read_view(&bytes).unwrap();
    assert_eq!(view.section(*b"ZERO").unwrap(), b"");
    assert_eq!(
        view.section(*b"DUPE"),
        Err(TraceError::Duplicate { tag: *b"DUPE" })
    );
    assert_eq!(
        view.section(TAG_MANIFEST),
        Err(TraceError::Missing { tag: TAG_MANIFEST })
    );
}

#[test]
fn every_manifest_shape_round_trips() {
    let mut none = manifest();
    none.dynlink = None;
    let mut no_interp = manifest();
    no_interp.dynlink.as_mut().unwrap().interpreter = None;
    no_interp.dynlink.as_mut().unwrap().libraries.clear();
    for m in [none, no_interp, manifest()] {
        assert_eq!(LaunchManifest::decode(&m.encode()).unwrap(), m);
    }
}

#[test]
fn a_cut_trace_is_incomplete_at_every_length() {
    let bytes = sample();
    for cut in 12..bytes.len() {
        assert_eq!(
            Trace::read(&bytes[..cut]),
            Err(TraceError::Incomplete),
            "cut at {cut} of {}",
            bytes.len()
        );
    }
}

#[test]
fn a_flipped_byte_in_any_section_is_rejected() {
    let bytes = sample();
    for at in 12..bytes.len() {
        let mut bad = bytes.clone();
        bad[at] ^= 0x40;
        assert!(Trace::read(&bad).is_err(), "flip at {at} went unnoticed");
    }
}

#[test]
fn a_flipped_payload_byte_names_its_section() {
    let mut bad = sample();
    // The manifest payload starts after header(12) + tag(4) + len(8).
    bad[12 + 12] ^= 1;
    assert_eq!(
        Trace::read(&bad),
        Err(TraceError::Corrupt { tag: TAG_MANIFEST })
    );
}

#[test]
fn magic_version_and_trailing_bytes_are_checked() {
    let mut bad = sample();
    bad[0] = b'X';
    assert_eq!(Trace::read(&bad), Err(TraceError::BadMagic));
    assert_eq!(Trace::read(b"short"), Err(TraceError::BadMagic));

    let mut newer = sample();
    newer[10..12].copy_from_slice(&(FORMAT_VERSION + 1).to_le_bytes());
    assert_eq!(
        Trace::read(&newer),
        Err(TraceError::TooNew {
            min_reader: FORMAT_VERSION + 1,
            reader: FORMAT_VERSION
        })
    );

    let mut tail = sample();
    tail.push(0);
    assert_eq!(
        Trace::read(&tail),
        Err(TraceError::TrailingBytes { left: 1 })
    );
}

#[test]
fn a_required_section_must_be_present_and_unique() {
    let mut w = TraceWriter::new();
    w.section(*b"DUPE", b"a").section(*b"DUPE", b"b");
    let t = Trace::read(&w.finish()).unwrap();
    assert_eq!(
        t.section(TAG_MANIFEST),
        Err(TraceError::Missing { tag: TAG_MANIFEST })
    );
    assert_eq!(
        t.section(*b"DUPE"),
        Err(TraceError::Duplicate { tag: *b"DUPE" })
    );
}

#[test]
fn a_hostile_manifest_is_an_error_not_an_allocation() {
    let mut cut = manifest().encode();
    cut.pop();
    assert!(LaunchManifest::decode(&cut).is_err());

    let mut huge = Vec::new();
    for s in ["h", "a"] {
        huge.extend_from_slice(&(s.len() as u64).to_le_bytes());
        huge.extend_from_slice(s.as_bytes());
    }
    huge.push(1); // dynlink present
    huge.extend_from_slice(&u64::MAX.to_le_bytes()); // mode string length
    assert!(matches!(
        LaunchManifest::decode(&huge),
        Err(DecodeError::LengthTooLarge { .. })
    ));

    let mut trailing = manifest().encode();
    trailing.push(7);
    assert!(matches!(
        LaunchManifest::decode(&trailing),
        Err(DecodeError::Trailing { left: 1 })
    ));
}

#[test]
fn write_atomic_leaves_the_whole_trace_and_no_temp_file() {
    let dir = std::env::temp_dir().join(format!("fisstrace_atomic_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("run.fisstrace");
    write_atomic(&path, &sample()).unwrap();
    assert!(Trace::read(&std::fs::read(&path).unwrap()).is_ok());
    assert!(!dir.join("run.fisstrace.incomplete").exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn a_footer_that_miscounts_the_sections_is_rejected() {
    // A footer written by hand, claiming sections that are not there; the
    // writer's own footer then trails it, but the miscount is reported first.
    let mut w = TraceWriter::new();
    w.section(*b"XTRA", b"x")
        .section(*b"END\0", &5u64.to_le_bytes());
    assert_eq!(
        Trace::read(&w.finish()),
        Err(TraceError::SectionCount {
            footer: 5,
            found: 1
        })
    );
}
