//! The public API: reading a file by range, analyzing one, and the shape of a
//! report.

mod common;

use std::io::ErrorKind;
use std::sync::mpsc;
use std::time::Duration;

use fission_model::{
    AnalyzeError, ContainerInfo, Coverage, CoverageState, DtypeCount, FileSource, Finding, Listing,
    Location, MetadataEntry, Options, Report, Severity, Source, Summary, TensorEntry, Verdict,
    analyze, analyze_file,
};

use common::{CALL_LEN_P0, gguf, safetensors, safetensors_pickle, zip_end_record};

fn analyzed(mut bytes: &[u8]) -> Report {
    analyze(&mut bytes, &Options::default()).expect("a report")
}

fn refused(mut bytes: &[u8]) -> bool {
    matches!(
        analyze(&mut bytes, &Options::default()),
        Err(AnalyzeError::NotAModel)
    )
}

/// Each finding as its id and offset.
fn findings(report: &Report) -> Vec<(&'static str, Option<u64>)> {
    report
        .findings
        .items
        .iter()
        .map(|finding| {
            let offset = finding.location.as_ref().and_then(|at| at.offset);
            (finding.id, offset)
        })
        .collect()
}

fn ids(report: &Report) -> Vec<&'static str> {
    findings(report).into_iter().map(|(id, _)| id).collect()
}

const PICKLE_UNREAD: &str = "the pickle reading of the file is not analyzed";
const ZIP_UNREAD: &str = "the ZIP reading of the file is not analyzed";

#[test]
fn a_file_source_reads_ranges() {
    let (_directory, path) = common::temp_file(b"0123456789");
    let mut source = FileSource::open(&path).unwrap();
    assert_eq!(source.len(), 10);
    assert!(!source.is_empty());
    let mut out = [0_u8; 3];
    source.read_exact_at(4, &mut out).unwrap();
    assert_eq!(&out, b"456");
    source.read_exact_at(0, &mut out).unwrap();
    assert_eq!(&out, b"012");
    let error = source.read_exact_at(8, &mut out).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
    assert!(source.read_exact_at(u64::MAX, &mut out).is_err());
}

#[test]
fn a_file_source_refuses_a_directory() {
    let (directory, _path) = common::temp_file(b"");
    let error = FileSource::open(directory.path()).err().expect("refused");
    assert_eq!(error.kind(), ErrorKind::InvalidInput);
}

/// `/dev/fd/N` is the caller's own descriptor on macOS, so reading through it
/// must not move where the caller reads next, and starts where the caller is.
#[cfg(unix)]
#[test]
fn reading_a_descriptor_path_does_not_move_the_descriptor() {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::fd::AsRawFd;

    let (_directory, path) = common::temp_file(b"0123456789");
    let mut held = std::fs::File::open(&path).unwrap();
    let through = format!("/dev/fd/{}", held.as_raw_fd());
    let mut source = FileSource::open(std::path::Path::new(&through)).unwrap();
    let mut out = [0_u8; 3];
    source.read_exact_at(4, &mut out).unwrap();
    assert_eq!(held.stream_position().unwrap(), 0);
    let mut all = Vec::new();
    held.read_to_end(&mut all).unwrap();
    assert_eq!(all, b"0123456789");

    // On Linux the path opens the file anew, so only macOS starts further in.
    if cfg!(target_os = "macos") {
        held.seek(SeekFrom::Start(2)).unwrap();
        let mut source = FileSource::open(std::path::Path::new(&through)).unwrap();
        assert_eq!(source.len(), 8);
        source.read_exact_at(0, &mut out).unwrap();
        assert_eq!(&out, b"234");
        assert_eq!(held.stream_position().unwrap(), 2);
    }
}

/// Opening a FIFO blocks until a writer comes, so it must not be opened at all.
#[cfg(unix)]
#[test]
fn a_file_source_refuses_a_fifo_without_opening_it() {
    let (directory, _path) = common::temp_file(b"");
    let fifo = directory.path().join("fifo");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    assert!(made.expect("mkfifo").success());
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(FileSource::open(&fifo).map(|_| ()).map_err(|e| e.kind()));
    });
    let opened = receiver.recv_timeout(Duration::from_secs(10));
    assert_eq!(opened, Ok(Err(ErrorKind::InvalidInput)));
}

#[test]
fn a_report_serializes_without_the_fields_it_does_not_have() {
    let report = Report {
        format: "gguf".to_string(),
        size: 64,
        verdict: Verdict::NoKnownRisk,
        coverage: Coverage {
            state: CoverageState::Incomplete,
            reasons: vec!["cut".to_string()],
        },
        findings: Listing {
            total: 2,
            offset: 0,
            items: vec![Finding {
                id: "gguf-truncated",
                severity: Severity::Dangerous,
                message: "cut".to_string(),
                location: Some(Location {
                    member: None,
                    offset: Some(3),
                }),
            }],
        },
        summary: Summary {
            tensors: 1,
            parameters: 4,
            tensor_bytes: 16,
            metadata_entries: 1,
            dtypes: vec![DtypeCount {
                dtype: "f32".to_string(),
                tensors: 1,
                parameters: 4,
                bytes: 16,
            }],
        },
        container: ContainerInfo {
            version: Some(3),
            byte_order: Some("little"),
            header_bytes: None,
            data_offset: None,
            alignment: None,
        },
        tensors: Listing {
            total: 1,
            offset: 0,
            items: vec![TensorEntry {
                name: "w".to_string(),
                dtype: "type_99".to_string(),
                shape: vec![4],
                parameters: None,
                bytes: None,
                offset: None,
                truncated: false,
            }],
        },
        metadata: Listing {
            total: 1,
            offset: 0,
            items: vec![MetadataEntry {
                key: "k".to_string(),
                kind: "string".to_string(),
                value: "v".to_string(),
                count: None,
                truncated: false,
            }],
        },
    };
    let expected = serde_json::json!({
        "format": "gguf",
        "size": 64,
        "verdict": "no_known_risk",
        "coverage": {"state": "incomplete", "reasons": ["cut"]},
        "findings": {"total": 2, "offset": 0, "items": [{
            "id": "gguf-truncated",
            "severity": "dangerous",
            "message": "cut",
            "location": {"offset": 3}
        }]},
        "summary": {
            "tensors": 1, "parameters": 4, "tensor_bytes": 16, "metadata_entries": 1,
            "dtypes": [{"dtype": "f32", "tensors": 1, "parameters": 4, "bytes": 16}]
        },
        "container": {"version": 3, "byte_order": "little"},
        "tensors": {"total": 1, "offset": 0, "items": [
            {"name": "w", "dtype": "type_99", "shape": [4], "truncated": false}
        ]},
        "metadata": {"total": 1, "offset": 0, "items": [
            {"key": "k", "type": "string", "value": "v", "truncated": false}
        ]}
    });
    assert_eq!(serde_json::to_value(&report).unwrap(), expected);
}

#[test]
fn default_options_show_fifty_rows_and_fifty_findings_per_id() {
    let options = Options::default();
    assert_eq!(
        (options.offset, options.limit, options.findings_limit),
        (0, 50, 50)
    );
}

#[test]
fn a_gguf_file_is_analyzed() {
    let bytes = gguf::two_tensors().build();
    let report = analyzed(&bytes);
    assert_eq!(report.format, "gguf");
    assert_eq!(report.size, bytes.len() as u64);
    assert_eq!(report.verdict, Verdict::Unknown);
    assert_eq!(report.coverage.state, CoverageState::Complete);
    assert_eq!(report.findings.total, 0);
    assert_eq!(report.tensors.total, 2);
    assert_eq!(report.tensors.items[0].name, "token_embd.weight");
    assert_eq!(report.metadata.items[0].value, "llama");
}

#[test]
fn a_safetensors_file_is_analyzed() {
    let header = r#"{"w":{"dtype":"F32","shape":[2],"data_offsets":[0,8]}}"#;
    let report = analyzed(&safetensors(header, 8));
    assert_eq!(report.format, "safetensors");
    assert_eq!(report.verdict, Verdict::Unknown);
    assert_eq!(report.coverage.state, CoverageState::Complete);
    assert_eq!(report.findings.total, 0);
    assert_eq!((report.summary.tensors, report.summary.parameters), (1, 2));
}

/// A tar whose first member is `storages`, as in a legacy PyTorch tar.
fn tar() -> Vec<u8> {
    let mut bytes = b"storages".to_vec();
    bytes.resize(512, 0);
    bytes[257..265].copy_from_slice(b"ustar\x0000");
    bytes
}

#[test]
fn a_format_that_is_not_analyzed_yet_is_named() {
    let torch_legacy: &[u8] = b"\x80\x02\x8a\x0a\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19.";
    let cases: [(&str, Vec<u8>); 12] = [
        ("pickle", b"\x80\x04K\x01.".to_vec()),
        // No signature claims these two: data only, and a reference that no
        // call follows.
        ("pickle", b"(lp0\nI1\na.".to_vec()),
        ("pickle", b"cos\nsystem\n".to_vec()),
        ("pytorch-legacy", torch_legacy.to_vec()),
        ("onnx", b"\x08\x08\x3a\x00".to_vec()),
        (
            "zip",
            b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00".to_vec(),
        ),
        ("zip", zip_end_record()),
        ("gzip", b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03".to_vec()),
        ("zlib", b"\x78\x9c\x03\x00\x00\x00\x00\x01".to_vec()),
        ("xz", b"\xfd7zXZ\x00\x00\x04".to_vec()),
        ("bzip2", b"BZh91AY&SY".to_vec()),
        ("tar", tar()),
    ];
    for (format, bytes) in cases {
        let report = analyzed(&bytes);
        assert_eq!(report.format, format);
        assert_eq!(report.size, bytes.len() as u64, "{format}");
        assert_eq!(report.verdict, Verdict::Unknown, "{format}");
        assert_eq!(report.coverage.state, CoverageState::Incomplete, "{format}");
        assert_eq!(
            report.coverage.reasons,
            [format!("{format} analysis is not implemented yet")]
        );
        assert_eq!(report.findings.total, 0, "{format}");
        assert_eq!(report.tensors.total, 0, "{format}");
    }
}

#[test]
fn an_input_that_is_no_model_is_refused() {
    let mut bios = vec![0; 0x1_0000];
    bios[0xfff0] = 0xe9;
    let inputs: [&[u8]; 12] = [
        b"",
        b"GGU",
        b"hello, world\n",
        // `P` is the opcode `PERSID`, and every line of text ends with what
        // ends its argument.
        b"Processing started\nPlease wait\n",
        br#"{"a": 1}"#,
        b"\x7fELF\x02\x01\x01\x00",
        b"MZ\x90\x00\x03\x00\x00\x00",
        b"\x80\x02\x00",
        // An extension code names nothing CPython has.
        b"\x82\x01\x00",
        b"ustar",
        &[0xff; 4096],
        &bios,
    ];
    for bytes in inputs {
        let start = &bytes[..bytes.len().min(16)];
        assert!(refused(bytes), "{start:?}");
    }
}

#[test]
fn a_file_is_analyzed_by_path_and_anything_else_is_an_error() {
    let (directory, path) = common::temp_file(&gguf::two_tensors().build());
    let report = analyze_file(&path, &Options::default()).expect("a report");
    assert_eq!(report.format, "gguf");

    let missing = directory.path().join("missing");
    match analyze_file(&missing, &Options::default()) {
        Err(AnalyzeError::Io(error)) => assert_eq!(error.kind(), ErrorKind::NotFound),
        other => panic!("{other:?}"),
    }
    match analyze_file(directory.path(), &Options::default()) {
        Err(AnalyzeError::Io(error)) => assert_eq!(error.kind(), ErrorKind::InvalidInput),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_analyze_error_says_what_went_wrong() {
    let not_a_model = AnalyzeError::NotAModel;
    assert_eq!(not_a_model.to_string(), "the input is not a model file");
    assert!(std::error::Error::source(&not_a_model).is_none());

    let io = AnalyzeError::Io(std::io::Error::other("disk gone"));
    assert_eq!(io.to_string(), "the input could not be read: disk gone");
    assert!(std::error::Error::source(&io).is_some());
}

/// CPython's `pickle.loads` runs `builtins.len("x")` from this safetensors file.
#[test]
fn a_safetensors_file_that_is_also_a_pickle_is_reported() {
    let bytes = safetensors_pickle(CALL_LEN_P0);
    let report = analyzed(&bytes);
    assert_eq!(report.format, "safetensors");
    // The `GLOBAL` follows the length and the header.
    assert_eq!(findings(&report), [("polyglot-pickle", Some(8 + 86))]);
    assert_eq!(report.findings.items[0].severity, Severity::Warning);
    assert_eq!(report.coverage.state, CoverageState::Incomplete);
    assert_eq!(report.coverage.reasons, [PICKLE_UNREAD]);
    // It is still analyzed as what it claims to be.
    assert_eq!(report.summary.tensors, 1);
}

/// The second byte of the tensor count is `V`, which takes everything up to the
/// newline that starts a metadata value. CPython runs what follows.
#[test]
fn a_gguf_file_that_is_also_a_pickle_is_reported() {
    let mut file = gguf::Gguf::default().kv(
        "x",
        gguf::Value::Str([b"\n" as &[u8], CALL_LEN_P0].concat()),
    );
    for index in 0..0x5600 {
        file = file.tensor(&format!("t{index}"), &[0], 0, 0);
    }
    let report = analyzed(&file.build());
    assert_eq!(report.format, "gguf");
    assert_eq!(ids(&report), ["polyglot-pickle"]);
    assert_eq!(report.coverage.reasons, [PICKLE_UNREAD]);
    assert_eq!(report.tensors.total, 0x5600);
}

/// An extension code is refused by CPython unless something registered it, and
/// a persistent id means something only to a loader that defines one. Lengths
/// and headers make both by chance.
#[test]
fn a_second_reading_that_names_and_runs_nothing_is_not_reported() {
    // A header of 0x0182 bytes: `EXT1`, code 1.
    let header = format!("{:<386}", "{}");
    let report = analyzed(&safetensors(&header, 0));
    assert_eq!(report.format, "safetensors");
    assert_eq!(report.findings.total, 0);
    assert_eq!(report.coverage.state, CoverageState::Complete);

    // A ZIP's signature starts with `P`, `PERSID`, and here a newline ends it.
    let zip = b"PK\x03\x04\x14\x00\x00\x00\x00\x00\n\x00\x00";
    let report = analyzed(zip);
    assert_eq!(report.format, "zip");
    assert_eq!(report.findings.total, 0);
}

#[test]
fn a_pickle_is_not_reported_as_a_second_reading_of_itself() {
    // The pickles after the magic number of a legacy file import and call.
    let mut legacy = b"\x80\x02\x8a\x0a\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19.".to_vec();
    legacy.extend_from_slice(b"\x80\x02cos\nsystem\n)R.");
    for bytes in [legacy, CALL_LEN_P0.to_vec()] {
        let report = analyzed(&bytes);
        assert!(report.format == "pickle" || report.format == "pytorch-legacy");
        assert_eq!(report.findings.total, 0, "{}", report.format);
        assert_eq!(report.coverage.reasons.len(), 1, "{}", report.format);
    }
}

#[test]
fn a_zip_end_record_makes_a_second_reading() {
    let header = r#"{"w":{"dtype":"U8","shape":[4],"data_offsets":[0,4]}}"#;
    let mut bytes = safetensors(header, 4);
    let at = bytes.len() as u64;
    bytes.extend(zip_end_record());
    let report = analyzed(&bytes);
    assert_eq!(report.format, "safetensors");
    assert_eq!(ids(&report), ["polyglot-zip", "safetensors-trailing-bytes"]);
    assert_eq!(findings(&report)[0], ("polyglot-zip", Some(at)));
    assert_eq!(report.coverage.reasons, [ZIP_UNREAD]);

    // A pickle is looked at for it too.
    let mut bytes = b"\x80\x04K\x01.".to_vec();
    bytes.extend(zip_end_record());
    let report = analyzed(&bytes);
    assert_eq!(report.format, "pickle");
    assert_eq!(findings(&report), [("polyglot-zip", Some(5))]);
    assert_eq!(
        report.coverage.reasons,
        ["pickle analysis is not implemented yet", ZIP_UNREAD]
    );
}

/// Whether the end record is found in a safetensors file that ends with `tail`.
fn has_zip_reading(tail: &[u8]) -> bool {
    let mut bytes = safetensors("{}", 0);
    bytes.extend_from_slice(tail);
    ids(&analyzed(&bytes)).contains(&"polyglot-zip")
}

#[test]
fn a_zip_end_record_counts_when_its_directory_fits_and_it_is_near_the_end() {
    // A directory longer than what comes before the record.
    let mut too_long = zip_end_record();
    too_long[12..16].copy_from_slice(&1000_u32.to_le_bytes());
    assert!(!has_zip_reading(&too_long));
    // One that just fits: the eight bytes of the length and two of the header.
    let mut fits = zip_end_record();
    fits[12..16].copy_from_slice(&10_u32.to_le_bytes());
    assert!(has_zip_reading(&fits));
    // A record cut before its end.
    assert!(!has_zip_reading(&zip_end_record()[..21]));

    // A reader searches the longest comment, 65,535 bytes, and the record.
    let mut far = zip_end_record();
    far[20..22].copy_from_slice(&u16::MAX.to_le_bytes());
    far.resize(65_557, b'c');
    assert!(has_zip_reading(&far));
    far.push(b'c');
    assert!(!has_zip_reading(&far));

    // ZIP64: the sizes are in a record that a locator before this one points at.
    let mut zip64 = b"PK\x06\x07".to_vec();
    zip64.resize(20, 0);
    let mut end = zip_end_record();
    end[12..20].fill(0xff);
    assert!(!has_zip_reading(&end));
    zip64.extend(end);
    assert!(has_zip_reading(&zip64));
}

/// A walk that ran out of opcodes has not shown that there is no second reading.
#[test]
fn a_second_reading_past_the_opcode_budget_leaves_coverage_incomplete() {
    let report = analyzed(&safetensors_pickle(&vec![b'N'; 5_000_000]));
    assert_eq!(report.format, "safetensors");
    assert_eq!(report.findings.total, 0);
    assert_eq!(
        report.coverage.reasons,
        ["the pickle reading of the file is longer than the 5,000,000 opcodes that are walked"]
    );
}

/// Text whose first lines read as an import, and then stop being a pickle.
#[test]
fn text_that_starts_like_a_pickle_is_refused() {
    let texts: [&[u8]; 4] = [
        b"cache\nbuild\n*.o\n",
        b"cat\ndog\nRabbit",
        b"certifi\nrequests\nurllib3\n",
        b"N.B. the nightly build is broken; do not merge.\n",
    ];
    for text in texts {
        assert!(refused(text), "{:?}", String::from_utf8_lossy(text));
    }
}

/// The padded file is past both walk bounds.
#[test]
fn a_padded_text_pickle_is_still_a_pickle_to_analyze() {
    let bytes = [&b"N0".repeat(2_500_000), CALL_LEN_P0].concat();
    let report = analyzed(&bytes);
    assert_eq!(report.format, "pickle");
    assert_eq!(report.coverage.state, CoverageState::Incomplete);
}

#[test]
fn a_frame_that_a_read_crosses_is_reported() {
    // `BININT2` takes one byte of its two from past the two-byte frame.
    let mut pickle = b"\x80\x04\x95\x02\0\0\0\0\0\0\0M\0\0\xff".to_vec();
    pickle.extend_from_slice(CALL_LEN_P0);
    let report = analyzed(&pickle);
    assert_eq!(report.format, "pickle");
    assert_eq!(findings(&report), [("pickle-frame-straddle", Some(11))]);
    assert_eq!(report.findings.items[0].severity, Severity::Warning);

    // A file cut inside a frame has not crossed its end.
    let cut = b"\x80\x04\x95\x20\0\0\0\0\0\0\0K\x01M\x02";
    let report = analyzed(cut);
    assert_eq!(report.findings.total, 0);
}

/// As `a_gguf_file_that_is_also_a_pickle_is_reported`, but what follows the
/// newline crosses a frame: read in a line, it imports nothing.
#[test]
fn a_crossed_frame_makes_a_second_reading_of_another_format() {
    let crossing: &[u8] = b"\n\x95\x02\0\0\0\0\0\0\0M\0\0\xff";
    let mut file =
        gguf::Gguf::default().kv("x", gguf::Value::Str([crossing, CALL_LEN_P0].concat()));
    for index in 0..0x5600 {
        file = file.tensor(&format!("t{index}"), &[0], 0, 0);
    }
    let report = analyzed(&file.build());
    assert_eq!(report.format, "gguf");
    // The value is not UTF-8, which is a finding of its own.
    assert_eq!(ids(&report), ["gguf-bad-string", "polyglot-pickle"]);
    assert_eq!(report.coverage.reasons, [PICKLE_UNREAD]);
}

/// A name that is cut to the printed length says so.
#[test]
fn a_name_that_is_cut_says_so() {
    let long = "n".repeat(10_000);
    let header = format!(
        r#"{{"__metadata__":{{"{long}":"v","k":"v"}},"{long}/../../etc":{{"dtype":"U8","shape":[1],"data_offsets":[0,1]}},"b":{{"dtype":"{long}","shape":[1],"data_offsets":[1,2]}},"c":{{"dtype":"U8","shape":[1],"data_offsets":[2,3]}}}}"#
    );
    let report = analyzed(&safetensors(&header, 3));
    let json = serde_json::to_value(&report).unwrap();
    let cut = |list: &str, index: usize| json[list]["items"][index]["truncated"].clone();
    assert_eq!(cut("tensors", 0), true, "a long name");
    assert_eq!(cut("tensors", 1), true, "a long dtype");
    assert_eq!(cut("tensors", 2), false);
    assert_eq!(cut("metadata", 0), true, "a long key");
    assert_eq!(cut("metadata", 1), false);
}
