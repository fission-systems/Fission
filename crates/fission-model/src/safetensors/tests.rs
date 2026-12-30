//! safetensors analysis of synthetic files. These need the crate-private
//! analyzer; they can move to `tests/` once `analyze` is public.

use serde_json::json;

use crate::fixtures::safetensors;
use crate::report::{CoverageState, Options, Report, ReportBuilder, Severity};

fn report_with(bytes: &[u8], options: &Options) -> Report {
    let mut source: &[u8] = bytes;
    let mut builder = ReportBuilder::new("safetensors", bytes.len() as u64, options);
    super::analyze(&mut source, &mut builder).expect("a slice reads");
    builder.finish()
}

fn report(bytes: &[u8]) -> Report {
    report_with(bytes, &Options::default())
}

fn ids(report: &Report) -> Vec<&'static str> {
    report
        .findings
        .items
        .iter()
        .map(|finding| finding.id)
        .collect()
}

fn complete(report: &Report) -> bool {
    report.coverage.state == CoverageState::Complete
}

/// One tensor's description.
fn tensor(name: &str, dtype: &str, shape: &str, begin: u64, end: u64) -> String {
    format!(r#""{name}":{{"dtype":"{dtype}","shape":{shape},"data_offsets":[{begin},{end}]}}"#)
}

/// A file of the described tensors and `data` bytes.
fn file(tensors: &[String], data: usize) -> Vec<u8> {
    safetensors(&format!("{{{}}}", tensors.join(",")), data)
}

const TWO: &str = r#"{"__metadata__":{"format":"pt"},"a":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]},"b":{"dtype":"I64","shape":[3],"data_offsets":[16,40]}}"#;

#[test]
fn a_file_with_two_tensors_is_described_exactly() {
    let header = TWO.len();
    let expected = json!({
        "format": "safetensors",
        "size": 8 + header + 40,
        "verdict": "unknown",
        "coverage": {"state": "complete", "reasons": []},
        "findings": {"total": 0, "offset": 0, "items": []},
        "summary": {
            "tensors": 2, "parameters": 7, "tensor_bytes": 40, "metadata_entries": 1,
            "dtypes": [
                {"dtype": "F32", "tensors": 1, "parameters": 4, "bytes": 16},
                {"dtype": "I64", "tensors": 1, "parameters": 3, "bytes": 24}
            ]
        },
        "container": {
            "byte_order": "little", "header_bytes": header, "data_offset": 8 + header
        },
        "tensors": {"total": 2, "offset": 0, "items": [
            {"name": "a", "dtype": "F32", "shape": [2, 2],
             "parameters": 4, "bytes": 16, "offset": 0, "truncated": false},
            {"name": "b", "dtype": "I64", "shape": [3],
             "parameters": 3, "bytes": 24, "offset": 16, "truncated": false}
        ]},
        "metadata": {"total": 1, "offset": 0, "items": [
            {"key": "format", "type": "string", "value": "pt", "truncated": false}
        ]}
    });
    let report = report(&safetensors(TWO, 40));
    assert_eq!(serde_json::to_value(report).unwrap(), expected);
}

#[test]
fn rows_are_listed_from_the_offset_up_to_the_limit() {
    let options = Options {
        offset: 1,
        limit: 1,
        ..Options::default()
    };
    let report = report_with(&safetensors(TWO, 40), &options);
    assert_eq!((report.tensors.total, report.tensors.items.len()), (2, 1));
    assert_eq!(report.tensors.items[0].name, "b");
    assert!(report.metadata.items.is_empty());
}

#[test]
fn whitespace_around_the_header_and_an_absent_metadata_are_fine() {
    for header in [" \t\r\n{} \n", "{\"__metadata__\":null}", "{}"] {
        let report = report(&safetensors(header, 0));
        assert!(report.findings.items.is_empty(), "{header:?}");
        assert!(complete(&report), "{header:?}");
    }
}

#[test]
fn every_dtype_of_the_reference_reader_has_its_size() {
    let dtypes: [(&str, u64); 22] = [
        ("F4", 4),
        ("F6_E2M3", 6),
        ("F6_E3M2", 6),
        ("BOOL", 8),
        ("U8", 8),
        ("I8", 8),
        ("F8_E5M2", 8),
        ("F8_E4M3", 8),
        ("F8_E8M0", 8),
        ("F8_E4M3FNUZ", 8),
        ("F8_E5M2FNUZ", 8),
        ("I16", 16),
        ("U16", 16),
        ("F16", 16),
        ("BF16", 16),
        ("I32", 32),
        ("U32", 32),
        ("F32", 32),
        ("C64", 64),
        ("F64", 64),
        ("I64", 64),
        ("U64", 64),
    ];
    for (dtype, bits) in dtypes {
        // Eight elements take as many bytes as one takes bits.
        let described = [tensor("w", dtype, "[8]", 0, bits)];
        let report = report(&file(&described, bits as usize));
        assert!(report.findings.items.is_empty(), "{dtype}");
        assert!(complete(&report), "{dtype}");
    }
}

#[test]
fn scalars_and_empty_tensors_are_sizes_like_any_other() {
    let described = [
        tensor("scalar", "F32", "[]", 0, 4),
        tensor("empty", "I32", "[2,0]", 4, 4),
    ];
    let report = report(&file(&described, 4));
    assert!(report.findings.items.is_empty(), "{:?}", report.findings);
    let sizes: Vec<_> = report
        .tensors
        .items
        .iter()
        .map(|t| (t.parameters, t.bytes))
        .collect();
    assert_eq!(sizes, [(Some(1), Some(4)), (Some(0), Some(0))]);
}

#[test]
fn a_header_that_is_not_the_described_object_is_bad() {
    let headers = [
        "[1]",
        "{} x",
        "{\"a\":",
        "{\"a\":1}",
        r#"{"__metadata__":{"a":1}}"#,
        r#"{"a":{"dtype":"U8","shape":[1]}}"#,
        r#"{"a":{"dtype":"U8","shape":[-1],"data_offsets":[0,1]}}"#,
        r#"{"a":{"dtype":"U8","shape":[1.5],"data_offsets":[0,1]}}"#,
        r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0]}}"#,
        r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1,2]}}"#,
        r#"{"a":{"dtype":8,"shape":[1],"data_offsets":[0,1]}}"#,
    ];
    for header in headers {
        let report = report(&safetensors(header, 0));
        assert_eq!(ids(&report), ["safetensors-bad-header"], "{header}");
        assert!(!complete(&report), "{header}");
    }
    let mut not_utf8 = safetensors("{\"__metadata__\":{\"a\":\"b\"}}", 0);
    let at = not_utf8.len() - 4;
    not_utf8[at] = 0xff;
    assert_eq!(ids(&report(&not_utf8)), ["safetensors-bad-header"]);
    assert_eq!(ids(&report(b"\x02\x00\x00")), ["safetensors-bad-header"]);
}

#[test]
fn a_header_over_the_limit_is_not_read() {
    for length in [u64::MAX, 100_000_001] {
        let mut bytes = length.to_le_bytes().to_vec();
        bytes.extend_from_slice(b"{}");
        let report = report(&bytes);
        assert_eq!(ids(&report), ["safetensors-header-limit"], "{length}");
        assert!(!complete(&report));
        assert_eq!(report.container.header_bytes, Some(length));
        assert_eq!(report.container.data_offset, None);
    }
}

#[test]
fn a_shape_past_the_rank_limit_is_not_kept() {
    let zeros = vec!["0"; 100_000].join(",");
    let described = [
        tensor("deep", "U8", &format!("[{zeros}]"), 0, 0),
        tensor("w", "U8", "[2]", 0, 2),
    ];
    let report = report(&file(&described, 2));
    assert_eq!(ids(&report), ["safetensors-header-limit"]);
    assert!(!complete(&report));
    assert_eq!(report.tensors.total, 2);
    let deep = &report.tensors.items[0];
    assert_eq!((deep.shape.len(), deep.parameters), (0, None));
}

#[test]
fn a_name_used_twice_is_reported_and_both_are_counted() {
    let described = [
        tensor("a", "U8", "[1]", 0, 1),
        tensor("\\u0061", "U8", "[1]", 1, 2),
    ];
    let report = report(&file(&described, 2));
    assert_eq!(ids(&report), ["safetensors-duplicate-key"]);
    assert_eq!(report.tensors.total, 2);
}

#[test]
fn a_repeated_key_is_reported_wherever_it_is() {
    for header in [
        r#"{"__metadata__":{"a":"1","a":"2"}}"#,
        r#"{"__metadata__":{},"__metadata__":{}}"#,
    ] {
        let report = report(&safetensors(header, 0));
        assert_eq!(ids(&report), ["safetensors-duplicate-key"], "{header}");
    }
    let header = r#"{"a":{"dtype":"U8","dtype":"U8","shape":[1],"data_offsets":[0,1]}}"#;
    let report = report(&safetensors(header, 1));
    assert_eq!(ids(&report), ["safetensors-duplicate-key"]);
    assert_eq!(report.tensors.total, 1);
}

#[test]
fn a_field_the_format_does_not_have_is_noted() {
    let header = r#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1],"x":[[[1]]]}}"#;
    let report = report(&safetensors(header, 1));
    assert_eq!(ids(&report), ["safetensors-extra-field"]);
    assert_eq!(report.findings.items[0].severity, Severity::Info);
    assert!(complete(&report));
}

#[test]
fn an_unknown_dtype_has_the_size_the_header_gives() {
    let report = report(&file(&[tensor("a", "Q9", "[3]", 0, 3)], 3));
    assert_eq!(ids(&report), ["safetensors-unknown-dtype"]);
    assert!(!complete(&report));
    let entry = &report.tensors.items[0];
    assert_eq!((entry.parameters, entry.bytes), (Some(3), Some(3)));
}

#[test]
fn unknown_dtypes_cannot_make_the_histogram_grow() {
    let described: Vec<_> = (0..100)
        .map(|i| tensor(&format!("t{i}"), &format!("Q{i}"), "[0]", 0, 0))
        .collect();
    let report = report(&file(&described, 0));
    assert_eq!(report.summary.tensors, 100);
    assert!(report.summary.dtypes.len() <= 17);
}

#[test]
fn a_range_that_is_not_the_shape_s_size_is_a_mismatch() {
    let huge = "[1099511627776,1099511627776]";
    let cases = [
        (tensor("a", "F32", "[2,2]", 0, 8), 8),
        // 12 bits are no whole number of bytes.
        (tensor("a", "F4", "[3]", 0, 2), 2),
        (tensor("a", "F4", "[3]", 0, 1), 1),
        (tensor("a", "U8", huge, 0, 0), 0),
        (tensor("a", "U8", "[0,9223372036854775807,3]", 0, 0), 0),
        // The dimensions fit, but not once they are counted in bits.
        (tensor("a", "U32", "[0,4611686018427387904]", 0, 0), 0),
        (tensor("a", "U8", "[1]", 1, 0), 0),
    ];
    for (described, data) in cases {
        let report = report(&file(std::slice::from_ref(&described), data));
        assert!(
            ids(&report).contains(&"safetensors-size-mismatch"),
            "{described}: {:?}",
            report.findings
        );
    }
}

#[test]
fn tensors_that_share_bytes_overlap() {
    let described = [
        tensor("a", "U8", "[4]", 0, 4),
        tensor("b", "U8", "[4]", 2, 6),
    ];
    let report = report(&file(&described, 6));
    assert_eq!(ids(&report), ["safetensors-overlap"]);
}

#[test]
fn bytes_that_belong_to_no_tensor_are_a_hole() {
    let described = [
        tensor("b", "U8", "[2]", 4, 6),
        tensor("a", "U8", "[2]", 0, 2),
    ];
    let report = report(&file(&described, 6));
    assert_eq!(ids(&report), ["safetensors-hole"]);
    let report = report_with(&file(&described[..1], 6), &Options::default());
    assert_eq!(ids(&report), ["safetensors-hole"]);
}

#[test]
fn a_cut_download_lists_its_tensors_and_is_incomplete() {
    let report = report(&safetensors(TWO, 20));
    assert_eq!(ids(&report), ["safetensors-out-of-bounds"]);
    assert!(!complete(&report));
    assert_eq!(report.tensors.total, 2);
}

#[test]
fn a_cut_header_lists_the_tensors_it_reaches() {
    let mut bytes = safetensors(TWO, 40);
    bytes.truncate(8 + TWO.find("\"b\"").unwrap() + 10);
    let report = report(&bytes);
    assert_eq!(ids(&report), ["safetensors-bad-header"]);
    assert!(!complete(&report));
    assert_eq!(report.tensors.total, 1);
    assert_eq!(report.metadata.total, 1);
}

#[test]
fn bytes_after_the_last_tensor_are_reported() {
    let report = report(&safetensors(TWO, 41));
    assert_eq!(ids(&report), ["safetensors-trailing-bytes"]);
    assert!(complete(&report));
}

#[test]
fn every_truncation_gives_a_report() {
    let bytes = safetensors(TWO, 40);
    for length in 0..bytes.len() {
        let report = report(&bytes[..length]);
        assert!(!complete(&report), "length {length}");
    }
    assert!(complete(&report(&bytes)));
}

#[test]
fn file_text_is_escaped() {
    let header = r#"{"__metadata__":{"k\u009b":"v\n"},"w\u2028":{"dtype":"U8\\","shape":[0],"data_offsets":[0,0]}}"#;
    let report = report(&safetensors(header, 0));
    assert_eq!(report.metadata.items[0].key, "k\\u{9b}");
    assert_eq!(report.metadata.items[0].value, "v\\n");
    assert_eq!(report.tensors.items[0].name, "w\\u{2028}");
    assert_eq!(report.tensors.items[0].dtype, "U8\\\\");
}

/// `count` empty tensors with distinct names.
fn empty_tensors(count: u64) -> Vec<String> {
    (0..count)
        .map(|i| tensor(&format!("t{i}"), "U8", "[0]", 0, 0))
        .collect()
}

#[test]
fn metadata_after_exactly_the_most_tensors_is_still_read() {
    let mut described = empty_tensors(1_000_000);
    described.push(r#""__metadata__":{"a":"b"}"#.to_string());
    let report = report(&file(&described, 0));
    assert!(report.findings.items.is_empty(), "{:?}", report.findings);
    assert!(complete(&report));
    assert_eq!(
        (report.tensors.total, report.metadata.total),
        (1_000_000, 1)
    );
}

#[test]
fn tensors_past_the_limit_are_not_read_and_no_gap_is_made_up() {
    let report = report(&file(&empty_tensors(1_000_001), 1));
    assert_eq!(ids(&report), ["safetensors-header-limit"]);
    assert!(!complete(&report));
    assert_eq!(report.tensors.total, 1_000_000);
}

#[test]
fn metadata_entries_past_the_limit_are_not_read() {
    let entries: Vec<_> = (0..1_000_001).map(|i| format!(r#""k{i}":"""#)).collect();
    let header = format!(r#"{{"__metadata__":{{{}}}}}"#, entries.join(","));
    let report = report(&safetensors(&header, 0));
    assert_eq!(ids(&report), ["safetensors-header-limit"]);
    assert!(!complete(&report));
    assert_eq!(report.metadata.total, 1_000_000);
}

#[test]
fn a_deeply_nested_extra_field_is_passed_over() {
    let nested = format!("{}{}", "[".repeat(1_000_000), "]".repeat(1_000_000));
    let header =
        format!(r#"{{"a":{{"dtype":"U8","shape":[0],"data_offsets":[0,0],"x":{nested}}}}}"#);
    let report = report(&safetensors(&header, 0));
    assert_eq!(ids(&report), ["safetensors-extra-field"]);
    assert!(complete(&report));
}

#[test]
fn a_header_that_fails_half_way_makes_no_claim_about_the_data() {
    let described = [tensor("a", "U8", "[1]", 0, 1), r#""b":1"#.to_string()];
    let report = report(&file(&described, 2));
    assert_eq!(ids(&report), ["safetensors-bad-header"]);
    assert_eq!(report.tensors.total, 1);
}

/// The reference reader's derived deserializer also takes a description as
/// `[dtype, shape, data_offsets]`.
#[test]
fn a_description_written_as_an_array_is_read_and_noted() {
    let array = report(&safetensors(r#"{"a":["U8",[1],[0,1]]}"#, 1));
    assert_eq!(ids(&array), ["safetensors-array-description"]);
    assert_eq!(array.findings.items[0].severity, Severity::Info);
    assert!(complete(&array));
    assert_eq!((array.summary.tensors, array.summary.tensor_bytes), (1, 1));
    // It takes three elements, no more and no fewer.
    for description in [r#"["U8",[1]]"#, r#"["U8",[1],[0,1],0]"#] {
        let report = report(&safetensors(&format!(r#"{{"a":{description}}}"#), 1));
        assert_eq!(ids(&report), ["safetensors-bad-header"], "{description}");
        assert!(!complete(&report), "{description}");
    }
}

/// The reference reader decodes the whole header, the fields it ignores too.
#[test]
fn a_field_that_is_passed_over_is_still_checked() {
    let values: [&[u8]; 4] = [
        b"\"\xff\"",
        br#""\ud800""#,
        br#"{"\ud800":1}"#,
        br#"[["\ud800"]]"#,
    ];
    for value in values {
        let mut header = br#"{"a":{"dtype":"U8","shape":[1],"data_offsets":[0,1],"x":"#.to_vec();
        header.extend_from_slice(value);
        header.extend_from_slice(b"}}");
        let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
        bytes.extend(header);
        bytes.push(0);
        let report = report(&bytes);
        let shown = String::from_utf8_lossy(value);
        assert!(ids(&report).contains(&"safetensors-bad-header"), "{shown}");
        assert!(!complete(&report), "{shown}");
    }
}
