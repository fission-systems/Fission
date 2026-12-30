//! GGUF analysis of synthetic files. These need the crate-private analyzer;
//! they can move to `tests/` once `analyze` is public.

use serde_json::{Value as Json, json};

use crate::fixtures::gguf::{ARRAY, Gguf, STRING, U8, U64, Value, text, texts, two_tensors};
use crate::report::{CoverageState, Options, Report, ReportBuilder, Severity};

fn report_with(bytes: &[u8], options: &Options) -> Report {
    let mut source: &[u8] = bytes;
    let mut builder = ReportBuilder::new("gguf", bytes.len() as u64, options);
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

/// A header with these two counts and nothing after them.
fn counts(tensors: u64, entries: u64) -> Vec<u8> {
    let mut bytes = b"GGUF\x03\x00\x00\x00".to_vec();
    bytes.extend_from_slice(&tensors.to_le_bytes());
    bytes.extend_from_slice(&entries.to_le_bytes());
    bytes
}

#[test]
fn a_file_with_two_tensors_is_described_exactly() {
    let bytes = two_tensors().build();
    let expected = json!({
        "format": "gguf",
        "size": 288,
        "verdict": "unknown",
        "coverage": {"state": "complete", "reasons": []},
        "findings": {"total": 0, "offset": 0, "items": []},
        "summary": {
            "tensors": 2, "parameters": 72, "tensor_bytes": 68, "metadata_entries": 1,
            "dtypes": [
                {"dtype": "f32", "tensors": 1, "parameters": 8, "bytes": 32},
                {"dtype": "q4_0", "tensors": 1, "parameters": 64, "bytes": 36}
            ]
        },
        "container": {
            "version": 3, "byte_order": "little",
            "header_bytes": 177, "data_offset": 192, "alignment": 32
        },
        "tensors": {"total": 2, "offset": 0, "items": [
            {"name": "token_embd.weight", "dtype": "f32", "shape": [4, 2],
             "parameters": 8, "bytes": 32, "offset": 0, "truncated": false},
            {"name": "blk.0.attn_q.weight", "dtype": "q4_0", "shape": [64],
             "parameters": 64, "bytes": 36, "offset": 32, "truncated": false}
        ]},
        "metadata": {"total": 1, "offset": 0, "items": [
            {"key": "general.architecture", "type": "string", "value": "llama",
             "truncated": false}
        ]}
    });
    assert_eq!(serde_json::to_value(report(&bytes)).unwrap(), expected);
}

#[test]
fn a_big_endian_file_says_the_same() {
    let little = serde_json::to_value(report(&two_tensors().build())).unwrap();
    let file = Gguf {
        big_endian: true,
        ..two_tensors()
    };
    let big = serde_json::to_value(report(&file.build())).unwrap();
    assert_eq!(big["container"]["byte_order"], "big");
    assert_eq!(big["container"]["version"], 3);
    for part in ["summary", "tensors", "metadata", "findings", "coverage"] {
        assert_eq!(big[part], little[part], "{part}");
    }
}

#[test]
fn rows_are_listed_from_the_offset_up_to_the_limit() {
    let options = Options {
        offset: 1,
        limit: 1,
        ..Options::default()
    };
    let report = report_with(&two_tensors().build(), &options);
    assert_eq!(report.tensors.total, 2);
    assert_eq!(report.tensors.offset, 1);
    let names: Vec<_> = report.tensors.items.iter().map(|t| &t.name).collect();
    assert_eq!(names, ["blk.0.attn_q.weight"]);
    assert_eq!(report.metadata.total, 1);
    assert!(report.metadata.items.is_empty());
    assert_eq!(report.summary.tensor_bytes, 68);
}

#[test]
fn only_versions_2_and_3_are_analyzed() {
    for version in [1, 4, 0] {
        let file = Gguf {
            version,
            ..two_tensors()
        };
        let report = report(&file.build());
        assert!(!complete(&report), "version {version}");
        assert_eq!(report.container.version, Some(version));
        assert_eq!(report.tensors.total, 0);
    }
    let file = Gguf {
        version: 2,
        ..two_tensors()
    };
    let report = report(&file.build());
    assert!(complete(&report));
    assert_eq!(report.tensors.total, 2);
}

#[test]
fn a_count_the_file_cannot_hold_ends_the_analysis() {
    for bytes in [
        counts(0, u64::MAX),
        counts(u64::MAX, 0),
        counts(0, 1 << 40),
        counts(1 << 40, 0),
    ] {
        let report = report(&bytes);
        assert_eq!(ids(&report), ["gguf-count-exceeds-file"]);
        assert!(!complete(&report));
    }
    // An array's count is bounded in the same way.
    let file = Gguf::default().kv(
        "tokens",
        Value::Raw(ARRAY, [&[8, 0, 0, 0][..], &u64::MAX.to_le_bytes()].concat()),
    );
    let report = report(&file.build());
    assert_eq!(ids(&report), ["gguf-count-exceeds-file"]);
    assert!(!complete(&report));
}

#[test]
fn dimensions_that_cannot_be_a_tensor_are_reported() {
    let cases: [(&[i64], i32); 5] = [
        (&[1 << 40, 1 << 40], 0),
        // 2^63 elements fit a `u64` but not the `i64` llama.cpp counts in.
        (&[1 << 32, 1 << 31], 24),
        (&[-1, 4], 0),
        // A `q4_0` row is made of blocks of 32.
        (&[33], 2),
        (&[], 2),
    ];
    for (dims, type_id) in cases {
        let report = report(&Gguf::default().tensor("w", dims, type_id, 0).build());
        assert_eq!(ids(&report), ["gguf-bad-tensor"], "{dims:?}");
        assert_eq!(report.tensors.total, 1);
        assert_eq!(report.tensors.items[0].bytes, None, "{dims:?}");
    }
}

#[test]
fn a_scalar_and_an_empty_tensor_are_sizes_like_any_other() {
    let file = Gguf::default()
        .tensor("scalar", &[], 0, 0)
        .tensor("empty", &[4, 0], 0, 32)
        .data(32);
    let report = report(&file.build());
    assert!(report.findings.items.is_empty(), "{:?}", report.findings);
    let sizes: Vec<_> = report
        .tensors
        .items
        .iter()
        .map(|tensor| (tensor.parameters, tensor.bytes))
        .collect();
    assert_eq!(sizes, [(Some(1), Some(4)), (Some(0), Some(0))]);
}

#[test]
fn an_unknown_tensor_type_has_no_size() {
    let report = report(&Gguf::default().tensor("w", &[8], 99, 0).build());
    assert!(!complete(&report));
    let tensor = &report.tensors.items[0];
    assert_eq!(tensor.dtype, "type_99");
    assert_eq!((tensor.parameters, tensor.bytes), (Some(8), None));
}

#[test]
fn unknown_tensor_types_cannot_make_the_histogram_grow() {
    let mut file = Gguf::default();
    for id in 0..100 {
        file = file.tensor(&format!("t{id}"), &[1], 1000 + id, 0);
    }
    let report = report(&file.tensor("known", &[1], 0, 0).build());
    assert_eq!(report.summary.tensors, 101);
    assert!(report.summary.dtypes.len() <= 18);
    let dtypes: Vec<_> = report.summary.dtypes.iter().map(|d| &d.dtype[..]).collect();
    assert!(dtypes.contains(&"f32"), "{dtypes:?}");
    assert!(dtypes.contains(&"(other)"), "{dtypes:?}");
    let counted: u64 = report.summary.dtypes.iter().map(|d| d.tensors).sum();
    assert_eq!(counted, 101);
}

#[test]
fn a_large_vocabulary_is_stored_as_a_preview() {
    let tokens: Vec<String> = (0..200_000).map(|i| format!("t{i}")).collect();
    let tokens: Vec<&str> = tokens.iter().map(String::as_str).collect();
    let file = Gguf::default().kv("tokenizer.ggml.tokens", texts(&tokens));
    let report = report(&file.build());
    assert!(complete(&report));
    assert!(report.findings.items.is_empty());
    let entry = &report.metadata.items[0];
    assert_eq!(entry.kind, "array[string]");
    assert_eq!(entry.count, Some(200_000));
    assert!(entry.truncated);
    assert_eq!(
        entry.value,
        r#"["t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", ...]"#
    );
}

#[test]
fn values_are_shown_with_their_types() {
    let file = Gguf::default()
        .kv("a", Value::U8(7))
        .kv("b", Value::I32(-1))
        .kv("c", Value::F32(1.5))
        .kv("d", Value::Bool(true))
        .kv("e", Value::U64(u64::MAX))
        .kv("f", Value::Array(U8, vec![Value::U8(1), Value::U8(2)]))
        .kv("g", text(&"x".repeat(5000)));
    let report = report(&file.build());
    let shown: Vec<_> = report
        .metadata
        .items
        .iter()
        .map(|e| (&e.kind[..], &e.value[..], e.count, e.truncated))
        .collect();
    let long = "x".repeat(4096);
    assert_eq!(
        shown,
        [
            ("u8", "7", None, false),
            ("i32", "-1", None, false),
            ("f32", "1.5", None, false),
            ("bool", "true", None, false),
            ("u64", "18446744073709551615", None, false),
            ("array[u8]", "[1, 2]", Some(2), false),
            ("string", &long[..], None, true),
        ]
    );
}

#[test]
fn a_gap_between_tensors_is_not_what_llama_cpp_loads() {
    let mut file = two_tensors().data(128);
    file.tensors[1].offset = 64;
    let report = report(&file.build());
    assert_eq!(ids(&report), ["gguf-offset-layout"]);
    assert!(complete(&report));
}

#[test]
fn tensors_that_share_bytes_overlap() {
    let mut file = two_tensors().data(64);
    file.tensors[1].offset = 0;
    let report = report(&file.build());
    assert_eq!(ids(&report), ["gguf-offset-layout", "gguf-overlap"]);
}

#[test]
fn a_cut_download_lists_its_tensors_and_is_incomplete() {
    let mut bytes = two_tensors().build();
    bytes.truncate(192 + 40);
    let report = report(&bytes);
    assert_eq!(ids(&report), ["gguf-tensor-out-of-bounds"]);
    assert_eq!(report.findings.items[0].severity, Severity::Warning);
    assert!(!complete(&report));
    assert_eq!(report.tensors.total, 2);
}

#[test]
fn bytes_after_the_last_tensor_and_its_padding_are_reported() {
    let mut bytes = two_tensors().build();
    bytes.push(0);
    assert_eq!(ids(&report(&bytes)), ["gguf-trailing-bytes"]);
    // A writer may leave out the padding after the last tensor.
    bytes.truncate(192 + 68);
    let cut = report(&bytes);
    assert!(cut.findings.items.is_empty(), "{:?}", cut.findings);
    assert!(complete(&cut));
}

#[test]
fn a_file_without_tensors_may_be_padded() {
    let file = Gguf::default().kv("general.architecture", text("llama"));
    let mut bytes = file.build();
    assert!(bytes.len() > file.header().len());
    let padded = report(&bytes);
    assert!(padded.findings.items.is_empty());
    assert_eq!(padded.container.data_offset, None);
    assert!(complete(&report(&file.header())));
    bytes.push(0);
    assert_eq!(ids(&report(&bytes)), ["gguf-trailing-bytes"]);
}

#[test]
fn a_name_used_twice_is_reported_and_both_are_counted() {
    let file = Gguf::default()
        .kv("k", Value::U8(1))
        .kv("k", Value::U8(2))
        .tensor("w", &[8], 0, 0)
        .tensor("w", &[8], 0, 32)
        .data(64);
    let report = report(&file.build());
    assert_eq!(
        ids(&report),
        ["gguf-duplicate-key", "gguf-duplicate-tensor"]
    );
    assert_eq!((report.metadata.total, report.tensors.total), (2, 2));
}

#[test]
fn an_array_of_arrays_is_read_and_reported() {
    let inner = Value::Array(U8, vec![Value::U8(1)]);
    let file = Gguf::default()
        .kv("nested", Value::Array(ARRAY, vec![inner]))
        .tensor("w", &[8], 0, 0)
        .data(32);
    let report = report(&file.build());
    assert_eq!(ids(&report), ["gguf-nested-array"]);
    assert!(complete(&report));
    assert_eq!(report.tensors.total, 1);
    let entry = &report.metadata.items[0];
    assert_eq!((&entry.value[..], entry.truncated), ("[[...]]", true));
}

#[test]
fn nesting_is_followed_to_a_depth() {
    let mut value = Value::U8(1);
    let mut element = U8;
    for _ in 0..100 {
        value = Value::Array(element, vec![value]);
        element = ARRAY;
    }
    let report = report(&Gguf::default().kv("deep", value).build());
    assert!(
        ids(&report).contains(&"gguf-limit"),
        "{:?}",
        report.findings
    );
    assert!(!complete(&report));
}

#[test]
fn an_alignment_that_is_not_a_u32_power_of_two_leaves_the_data_unplaced() {
    for value in [Value::U64(64), Value::U32(3), Value::U32(0), text("32")] {
        let file = two_tensors().kv("general.alignment", value.clone());
        let report = report(&file.build());
        assert_eq!(ids(&report), ["gguf-bad-alignment"], "{value:?}");
        assert!(!complete(&report));
        assert_eq!(report.container.data_offset, None);
        assert_eq!(report.container.alignment, None);
        assert_eq!(report.tensors.total, 2);
    }
}

#[test]
fn the_alignment_of_the_file_is_used() {
    let mut file = two_tensors()
        .kv("general.alignment", Value::U32(64))
        .data(128);
    file.alignment = 64;
    file.tensors[1].offset = 64;
    let report = report(&file.build());
    assert!(report.findings.items.is_empty(), "{:?}", report.findings);
    assert_eq!(report.container.alignment, Some(64));
    assert_eq!(report.container.data_offset.map(|at| at % 64), Some(0));
}

#[test]
fn text_that_is_not_utf8_is_reported() {
    let bad = Value::Str(b"a\xff".to_vec());
    let mut file = Gguf::default()
        .kv("value", bad.clone())
        .kv("array", Value::Array(STRING, vec![bad]))
        .kv("key", Value::U8(1))
        .tensor("w", &[8], 0, 0)
        .data(32);
    file.kv[2].0 = b"k\xff".to_vec();
    file.tensors[0].name = b"w\xff".to_vec();
    let report = report(&file.build());
    assert_eq!(ids(&report), ["gguf-bad-string"; 4]);
    assert_eq!(report.tensors.items[0].name, "w\u{fffd}");
    assert_eq!(report.metadata.items[0].value, "a\u{fffd}");
}

#[test]
fn file_text_is_escaped() {
    let file = Gguf::default()
        .kv("k\u{9b}", text("v\u{e0041}"))
        .tensor("w\n", &[8], 0, 0)
        .data(32);
    let report = report(&file.build());
    assert_eq!(report.metadata.items[0].key, "k\\u{9b}");
    assert_eq!(report.metadata.items[0].value, "v\\u{e0041}");
    assert_eq!(report.tensors.items[0].name, "w\\n");
}

#[test]
fn a_type_code_that_does_not_exist_ends_the_analysis() {
    let element = [&99_i32.to_le_bytes()[..], &1_u64.to_le_bytes(), &[0]].concat();
    for value in [Value::Raw(13, vec![0]), Value::Raw(ARRAY, element)] {
        let report = report(&two_tensors().kv("k", value).build());
        assert_eq!(ids(&report), ["gguf-bad-value-type"]);
        assert!(!complete(&report));
        assert_eq!(report.tensors.total, 0);
    }
}

#[test]
fn a_tensor_rank_past_the_limit_ends_the_tensor_table() {
    let report = report(&two_tensors().tensor("deep", &[1; 33], 0, 96).build());
    assert_eq!(ids(&report), ["gguf-limit"]);
    assert!(!complete(&report));
    assert_eq!(report.tensors.total, 2);
}

#[test]
fn a_key_longer_than_a_classified_name_is_past_a_limit() {
    let report = report(&two_tensors().kv(&"k".repeat(5000), Value::U8(1)).build());
    assert_eq!(ids(&report), ["gguf-limit"]);
    assert!(!complete(&report));
    assert_eq!(report.tensors.total, 2);
}

#[test]
fn an_array_past_the_element_limit_is_walked_over() {
    let count = 1_000_001_u64;
    let mut bytes = U8.to_le_bytes().to_vec();
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes.resize(bytes.len() + 1_000_001, 7);
    let report = report(&two_tensors().kv("big", Value::Raw(ARRAY, bytes)).build());
    assert_eq!(ids(&report), ["gguf-limit"]);
    assert!(!complete(&report));
    assert_eq!(report.tensors.total, 2);
    assert_eq!(report.metadata.items[1].count, Some(count));
}

#[test]
fn every_truncation_gives_a_report() {
    let bytes = two_tensors()
        .kv("tokens", texts(&["a", "b"]))
        .kv("count", Value::Raw(U64, 9_u64.to_le_bytes().to_vec()))
        .build();
    let whole = report(&bytes);
    assert!(complete(&whole), "{:?}", whole.coverage);
    let data_offset = whole.container.data_offset.unwrap();
    // The last tensor's data ends 68 bytes after the data starts.
    let needed = usize::try_from(data_offset).unwrap() + 68;
    for length in 0..=bytes.len() {
        let report = report(&bytes[..length]);
        assert_eq!(complete(&report), length >= needed, "length {length}");
    }
}

fn template_findings(key: &str, value: Value) -> Vec<Json> {
    let report = report(&Gguf::default().kv(key, value).build());
    report
        .findings
        .items
        .iter()
        .map(|finding| serde_json::to_value(finding).unwrap())
        .collect()
}

#[test]
fn a_chat_template_that_reaches_into_objects_is_reported() {
    let templates = [
        r"{{ x|attr('\x5f\x5fclass') }}",
        "{{ self.__init__ }}",
        "{{ x['_' ~ 'y'] }}",
    ];
    for template in templates {
        let found = template_findings("tokenizer.chat_template", text(template));
        assert!(!found.is_empty(), "{template}");
        for finding in found {
            assert_eq!(finding["id"], "chat-template-suspicious", "{template}");
            assert_eq!(finding["severity"], "warning");
        }
    }
}

#[test]
fn a_plain_chat_template_is_not_reported() {
    let template = "{% for m in messages %}{{ m['content'] }}{% endfor %}";
    let found = template_findings("tokenizer.chat_template", text(template));
    assert!(found.is_empty(), "{found:?}");
    // Text that is no template is not read as one.
    let found = template_findings("general.description", text("{{ self.__init__ }}"));
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn every_chat_template_value_is_read() {
    let bad = "{{ self.__init__ }}";
    for (key, value) in [
        ("tokenizer.chat_template.tool_use", text(bad)),
        ("tokenizer.chat_templates", texts(&["default", bad])),
    ] {
        assert_eq!(template_findings(key, value).len(), 1, "{key}");
    }
    // A duplicate key does not hide the second value.
    let file = Gguf::default()
        .kv("tokenizer.chat_template", text("{{ 'ok' }}"))
        .kv("tokenizer.chat_template", text(bad));
    assert_eq!(
        ids(&report(&file.build())),
        ["chat-template-suspicious", "gguf-duplicate-key"]
    );
}

#[test]
fn a_string_past_the_kept_length_is_not_read_as_a_template() {
    let template = format!("{}{{{{ self.__init__ }}}}", " ".repeat(16 * 1024 * 1024));
    let file = two_tensors().kv("tokenizer.chat_template", text(&template));
    let report = report(&file.build());
    assert_eq!(ids(&report), ["gguf-limit"]);
    assert!(!complete(&report));
    let entry = &report.metadata.items[1];
    assert_eq!((entry.value.len(), entry.truncated), (4096, true));
    assert_eq!(report.tensors.total, 2);
}

#[test]
fn keys_and_tensors_past_the_limits_are_still_counted() {
    let mut file = Gguf::default();
    for i in 0..1_000_001 {
        file = file.kv(&format!("k{i}"), Value::U8(0));
    }
    let many_keys = report(&file.build());
    assert_eq!(ids(&many_keys), ["gguf-limit"]);
    assert!(!complete(&many_keys));
    assert_eq!(many_keys.metadata.total, 1_000_001);

    let mut file = Gguf::default();
    for i in 0..1_000_001 {
        file = file.tensor(&format!("t{i}"), &[0], 0, 0);
    }
    let many_tensors = report(&file.data(1).build());
    // The tensors are not all placed, so nothing is said about their data.
    assert_eq!(ids(&many_tensors), ["gguf-limit"]);
    assert!(!complete(&many_tensors));
    assert_eq!(many_tensors.tensors.total, 1_000_001);
}

/// The data of a tensor of unknown size, and of every one after it, is not
/// placed, and nor is what follows the last.
#[test]
fn a_tensor_whose_size_cannot_be_computed_leaves_coverage_incomplete() {
    // `q4_0` is made of blocks of 32, so no row has 33 elements.
    let bytes = Gguf::default()
        .tensor("t", &[33], 2, 0)
        .data(1_000_000)
        .build();
    let report = report(&bytes);
    assert_eq!(ids(&report), ["gguf-bad-tensor"]);
    assert!(!complete(&report), "{:?}", report.coverage);
}
