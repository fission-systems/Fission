//! Signatures: which bytes are claimed as a model, and which are not.
//!
//! The pickle bytes are what CPython's `pickle.dumps` writes, or are written by
//! hand from the opcodes CPython's `_pickle.c` accepts.

use fission_model::ModelFormat::{Gguf, Onnx, Pickle, Safetensors, TorchLegacy};
use fission_model::{
    AnalyzeError, CoverageState, ModelFormat, Options, Source, analyze, sniff, sniff_source,
};

/// `print("hi")` on load, protocol 4.
const CALL_P4: &[u8] = b"\x80\x04\x95\x1f\x00\x00\x00\x00\x00\x00\x00\x8c\x08builtins\x94\
\x8c\x05print\x94\x93\x94\x8c\x02hi\x94\x85\x94R\x94.";
/// The same in protocol 1, which writes no `PROTO`.
const CALL_P1: &[u8] = b"c__builtin__\nprint\nq\x00(X\x02\x00\x00\x00hiq\x01tq\x02Rq\x03.";
/// Protocol 1 named by a `PROTO` opcode.
const CALL_PROTO_1: &[u8] = b"\x80\x01cbuiltins\nprint\n(X\x02\x00\x00\x00hitR.";
/// A protocol 0 call, followed by bytes that are not opcodes.
const CALL_P0_THEN_JUNK: &[u8] = b"cos\nsystem\n(S'x'\ntR\xff\xff";
/// A protocol 0 pickle that starts like a TE executable (`VZ`).
const CALL_VZ: &[u8] = b"VZ\n0cbuiltins\nprint\n(S'x'\ntR.";
/// `pickle.dumps` of lists, dicts, sets and numbers, protocol 4: no import.
const DATA_P4: &[u8] = b"\x80\x04\x958\x00\x00\x00\x00\x00\x00\x00}\x94(\x8c\x01a\x94]\x94(K\x01\
G@\x04\x00\x00\x00\x00\x00\x00K\x03\x85\x94e\x8c\x01b\x94C\x02xy\x94\x8c\x01s\x94\x8f\x94(K\x01\
\x90\x8c\x01f\x94(K\x02\x91\x94u.";
/// The first pickle of a legacy `torch.save` file, in protocols 0 (and 1), 2 and 4.
const MAGIC_P0: &[u8] = b"L119547037146038801333356L\n.";
const MAGIC_P2: &[u8] = b"\x80\x02\x8a\x0a\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19.";
const MAGIC_P4: &[u8] =
    b"\x80\x04\x95\x0d\x00\x00\x00\x00\x00\x00\x00\x8a\x0a\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19.";

/// A safetensors file: the header's length, then `header`.
fn safetensors(header: &str) -> Vec<u8> {
    let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(header.as_bytes());
    bytes
}

/// A protocol 2 pickle of 70,000 `True`s, which no `STOP` ends.
fn long_data_pickle() -> Vec<u8> {
    let mut bytes = b"\x80\x02".to_vec();
    bytes.resize(70_002, 0x88);
    bytes
}

fn varint(mut value: u64, out: &mut Vec<u8>) {
    while value >= 0x80 {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// A protobuf varint field.
fn number(field: u64, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    varint(field << 3, &mut out);
    varint(value, &mut out);
    out
}

/// A protobuf length-delimited field.
fn delimited(field: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    varint(field << 3 | 2, &mut out);
    varint(payload.len() as u64, &mut out);
    out.extend_from_slice(payload);
    out
}

/// `GraphProto { node: [NodeProto { op_type: "Relu" }], name: "g" }`
fn graph() -> Vec<u8> {
    [delimited(1, &delimited(4, b"Relu")), delimited(2, b"g")].concat()
}

/// `ir_version`, `producer_name`, `graph`, `opset_import`.
fn onnx() -> Vec<u8> {
    [
        number(1, 8),
        delimited(2, b"test"),
        delimited(7, &graph()),
        delimited(8, &number(2, 17)),
    ]
    .concat()
}

fn onnx_graph_first() -> Vec<u8> {
    [delimited(7, &graph()), number(1, 8)].concat()
}

/// Cut inside the graph.
fn onnx_cut() -> Vec<u8> {
    let mut bytes = onnx();
    bytes.truncate(12);
    bytes
}

/// Every claimed vector with its format.
fn claimed() -> Vec<(&'static str, Vec<u8>, ModelFormat)> {
    let without_stop = CALL_P4[..CALL_P4.len() - 1].to_vec();
    vec![
        ("gguf magic", b"GGUF".to_vec(), Gguf),
        (
            "gguf header",
            b"GGUF\x03\x00\x00\x00\x02\x00\x00\x00".to_vec(),
            Gguf,
        ),
        ("safetensors", safetensors(r#"{"w":{}}"#), Safetensors),
        ("safetensors empty", safetensors("{}"), Safetensors),
        ("safetensors newline", safetensors("{\n}"), Safetensors),
        (
            "safetensors leading spaces",
            safetensors(" \t\r\n {\"a\":1}"),
            Safetensors,
        ),
        (
            "safetensors cut after the brace",
            safetensors("{"),
            Safetensors,
        ),
        (
            "safetensors cut in the whitespace",
            b"\x64\x00\x00\x00\x00\x00\x00\x00   ".to_vec(),
            Safetensors,
        ),
        ("protocol 4 call", CALL_P4.to_vec(), Pickle),
        ("protocol 4 call without STOP", without_stop, Pickle),
        ("protocol 1 call", CALL_P1.to_vec(), Pickle),
        ("PROTO 1 call", CALL_PROTO_1.to_vec(), Pickle),
        (
            "protocol 0 call then junk",
            CALL_P0_THEN_JUNK.to_vec(),
            Pickle,
        ),
        ("protocol 0 VZ", CALL_VZ.to_vec(), Pickle),
        (
            "protocol 0 import and STOP",
            b"cos\nsystem\n.".to_vec(),
            Pickle,
        ),
        ("protocol 0 INST", b"(S'x'\nios\nsystem\n.".to_vec(), Pickle),
        (
            "protocol 2 import then junk",
            b"\x80\x02cos\nsystem\n\xff".to_vec(),
            Pickle,
        ),
        (
            "protocol 2 persistent load",
            b"\x80\x02NQ.\xff".to_vec(),
            Pickle,
        ),
        ("protocol 2 EXT", b"\x80\x02\x82\x01.\xff".to_vec(), Pickle),
        ("protocol 4 data", DATA_P4.to_vec(), Pickle),
        ("two data pickles", [DATA_P4, DATA_P4].concat(), Pickle),
        ("protocol 4 data cut", DATA_P4[..30].to_vec(), Pickle),
        ("70,000 opcodes of data", long_data_pickle(), Pickle),
        (
            "legacy protocol 0",
            [MAGIC_P0, b"M\xe9\x03."].concat(),
            TorchLegacy,
        ),
        (
            "legacy protocol 2",
            [MAGIC_P2, b"\x80\x02M\xe9\x03."].concat(),
            TorchLegacy,
        ),
        (
            "legacy protocol 3",
            {
                let mut bytes = MAGIC_P2.to_vec();
                bytes[1] = 3;
                bytes
            },
            TorchLegacy,
        ),
        ("legacy protocol 4", MAGIC_P4.to_vec(), TorchLegacy),
        ("onnx", onnx(), Onnx),
        ("onnx graph first", onnx_graph_first(), Onnx),
        ("onnx cut in the graph", onnx_cut(), Onnx),
        (
            "onnx cut in a graph that comes first",
            b"\x3a\xff\xff\x03\x0a".to_vec(),
            Onnx,
        ),
        (
            "onnx cut in a field after ir_version",
            [number(1, 8), b"\x12\x64te".to_vec()].concat(),
            Onnx,
        ),
    ]
}

fn assert_claimed(prefix: &str) {
    let mut checked = 0;
    for (name, bytes, format) in claimed() {
        if name.starts_with(prefix) {
            assert_eq!(sniff(&bytes), Some(format), "{name}");
            checked += 1;
        }
    }
    assert!(checked > 0, "no vector named {prefix}");
}

#[test]
fn gguf_is_claimed_by_its_magic() {
    assert_claimed("gguf");
}

#[test]
fn safetensors_is_claimed_by_its_header_even_when_cut() {
    assert_claimed("safetensors");
}

#[test]
fn a_protocol_2_pickle_is_claimed_when_it_references_or_is_all_pickle() {
    assert_claimed("protocol 4");
    assert_claimed("protocol 2");
    assert_claimed("two data");
    assert_claimed("70,000");
}

#[test]
fn an_older_pickle_is_claimed_when_it_calls_or_completes_an_import() {
    assert_claimed("protocol 1");
    assert_claimed("PROTO 1");
    assert_claimed("protocol 0");
}

#[test]
fn legacy_torch_save_is_claimed_by_its_magic_number() {
    assert_claimed("legacy");
}

#[test]
fn onnx_is_claimed_by_its_top_level_fields() {
    assert_claimed("onnx");
}

#[test]
fn programs_and_text_are_not_claimed() {
    let not_claimed: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("short GGUF", b"GGU".to_vec()),
        (
            "ELF",
            b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00".to_vec(),
        ),
        (
            "PE",
            b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00".to_vec(),
        ),
        ("Mach-O", b"\xcf\xfa\xed\xfe\x07\x00\x00\x01".to_vec()),
        ("Wasm", b"\x00asm\x01\x00\x00\x00".to_vec()),
        ("DEX", b"dex\n035\x00".to_vec()),
        (
            "Intel HEX",
            b":10010000214601360121470136007EFE09D2190140\n".to_vec(),
        ),
        ("S-record", b"S00600004844521B\n".to_vec()),
        ("text that underflows", b"cat\ndog\nRabbit".to_vec()),
        ("text with a colon", b":hello world".to_vec()),
        ("JSON", b"{\"a\": [1, 2, 3]}\n".to_vec()),
        ("PROTO then junk", b"\x80\x02\x00".to_vec()),
        ("zeros", vec![0; 0x1_0000]),
        ("ones", vec![0xff; 0x1_0000]),
        ("header length then a list", safetensors("[\"w\"]")),
        ("header length then junk after the brace", safetensors("{x")),
        (
            "header length that no reader takes",
            b"\xff\xff\xff\xff\x00\x00\x00\x00{\"".to_vec(),
        ),
        (
            "zero header length",
            b"\x00\x00\x00\x00\x00\x00\x00\x00{\"".to_vec(),
        ),
        ("data then junk", b"\x80\x02N.\xff".to_vec()),
        ("data without an import", b"(lp0\n.".to_vec()),
        ("import without STOP or call", b"cos\nsystem\n".to_vec()),
        ("a name that is no identifier", b"cfoo bar\nbaz\n.".to_vec()),
        ("a call after an underflow", b"0cos\nsystem\n)R.".to_vec()),
        ("onnx without a graph", number(1, 8)),
        ("onnx without ir_version", delimited(7, &graph())),
        (
            "onnx with ir_version 0",
            [number(1, 0), delimited(7, &graph())].concat(),
        ),
        (
            "onnx with ir_version 33",
            [number(1, 33), delimited(7, &graph())].concat(),
        ),
        (
            "onnx with an unknown field and no ir_version",
            [delimited(7, &graph()), number(9, 1)].concat(),
        ),
        (
            "onnx with a wrong wire type and no graph",
            [number(1, 8), number(2, 1)].concat(),
        ),
        (
            "onnx whose last ir_version is 33",
            [onnx(), number(1, 33)].concat(),
        ),
        (
            "onnx with a group that nothing opened",
            [onnx(), vec![0x4c]].concat(),
        ),
        (
            "onnx whose graph is text",
            [number(1, 8), delimited(7, b"hello")].concat(),
        ),
    ];
    for (name, bytes) in not_claimed {
        assert_eq!(sniff(&bytes), None, "{name}");
    }
}

/// A name that is no identifier is allowed from protocol 2 on.
#[test]
fn protocol_2_takes_any_name() {
    assert_eq!(sniff(b"\x80\x02cfoo bar\nbaz\n.\xff"), Some(Pickle));
}

#[test]
fn no_prefix_of_a_claimed_vector_panics() {
    for (_, bytes, _) in claimed() {
        // Every length, except that a long run of one opcode is sampled.
        let mut length = 0;
        while length <= bytes.len() {
            let _ = sniff(&bytes[..length]);
            length += if length < 1024 { 1 } else { 97 };
        }
    }
}

#[test]
fn a_source_gives_the_same_answer_as_its_bytes() {
    for (name, bytes, format) in claimed() {
        let mut source: &[u8] = &bytes;
        assert_eq!(sniff_source(&mut source).unwrap(), Some(format), "{name}");
    }
}

#[test]
fn formats_have_stable_names() {
    let named = [
        (Gguf, "gguf"),
        (Safetensors, "safetensors"),
        (Pickle, "pickle"),
        (TorchLegacy, "pytorch-legacy"),
        (Onnx, "onnx"),
    ];
    for (format, name) in named {
        assert_eq!(format.to_string(), name);
        assert_eq!(serde_json::to_value(format).unwrap(), name);
    }
}

/// `os.system("echo harmless")` on load, protocol 0.
const SYSTEM_P0: &[u8] = b"cos\nsystem\n(S'echo harmless'\ntR.";

/// Each of `prefixes`, followed by [`SYSTEM_P0`], is claimed as a pickle.
fn assert_payload_after_is_claimed(prefixes: &[&[u8]]) {
    for prefix in prefixes {
        let bytes = [prefix, SYSTEM_P0].concat();
        let shown = String::from_utf8_lossy(prefix).escape_debug().to_string();
        assert_eq!(sniff(&bytes), Some(Pickle), "{shown}");
    }
}

/// CPython 3.9 to 3.12 read the lines of `INT` and `LONG` in base 0.
#[test]
fn an_integer_with_a_base_prefix_does_not_hide_a_pickle() {
    assert_payload_after_is_claimed(&[
        b"I0x1\n0",
        b"\x80\x02I0x1\n0",
        b"\x80\x04L0x1L\n0",
        b"I0o7\n0",
        b"\x80\x02I0b1\n0",
        b"\x80\x02I-0X1F\n0",
        b"L0x_1\n0",
    ]);
}

/// glibc's `strtol` converts nothing from these and sets no `errno`, so on
/// Linux CPython pushes 0 and goes on.
#[test]
fn an_int_line_that_starts_with_nul_does_not_hide_a_pickle() {
    assert_payload_after_is_claimed(&[b"\x80\x02I\0\n0", b"I\0\n0", b"I\0junk\n0"]);
}

/// `pickle.py` reads a `FLOAT` line with `float()`.
#[test]
fn a_float_that_only_pickle_py_reads_does_not_hide_a_pickle() {
    assert_payload_after_is_claimed(&[b"F 1\n0", b"F\x0c01\x0b\n0", b"F1_0.5\n0"]);
}

/// The format `analyze` names, or `None` for input it does not take.
fn analyzed_as(mut bytes: &[u8]) -> Option<String> {
    match analyze(&mut bytes, &Options::default()) {
        Ok(report) => Some(report.format),
        Err(AnalyzeError::NotAModel) => None,
        Err(error) => panic!("{error}"),
    }
}

/// `POP`s and `NONE`s before the payload, up to and past both walk bounds. The
/// signature takes no padding for evidence; the analysis, which walks further,
/// still names the file.
#[test]
fn a_padded_text_pickle_is_named_by_analysis_not_by_the_signature() {
    for pairs in [50_000, 2_500_000] {
        let bytes = [&b"N0".repeat(pairs), SYSTEM_P0].concat();
        assert_eq!(sniff(&bytes), None, "{pairs} pairs");
        assert_eq!(
            analyzed_as(&bytes).as_deref(),
            Some("pickle"),
            "{pairs} pairs"
        );
    }
}

/// An import or a finished pickle before the walk runs out is evidence.
#[test]
fn a_text_pickle_that_imports_before_the_walk_ends_is_claimed() {
    let padding = b"N".repeat(200_000);
    let importing = [b"cos\nsystem\n" as &[u8], &padding].concat();
    assert_eq!(sniff(&importing), Some(Pickle));
    let finished = [b"N." as &[u8], &padding].concat();
    assert_eq!(sniff(&finished), Some(Pickle));
}

/// Runs of one byte walk as protobuf fields or as opcodes for as long as either
/// is walked. Padding in front of a BIOS image is such a run.
#[test]
fn running_out_of_walk_is_not_a_signature() {
    let runs: [(&str, Vec<u8>); 6] = [
        ("spaces", vec![b' '; 300_000]),
        ("digits", b"0 ".repeat(300_000)),
        ("dashes", vec![b'-'; 2_000_000]),
        ("0x55", vec![0x55; 512 * 1024]),
        ("NONEs", vec![b'N'; 200_000]),
        ("MARKs", vec![b'('; 200_000]),
    ];
    for (name, bytes) in runs {
        assert_eq!(sniff(&bytes), None, "{name}");
    }
    assert_eq!(analyzed_as(&vec![b' '; 300_000]), None);
}

/// A cabinet starts `MSCF`, four zeros and its size, so its first eight bytes
/// pass for a header length, and a size such as 0x227b for the start of a
/// header.
#[test]
fn a_cabinet_whose_size_reads_as_json_is_not_safetensors() {
    for size in [0x097b_u32, 0x227b, 0x1_227b, 0x7d7b] {
        let mut cabinet = b"MSCF\0\0\0\0".to_vec();
        cabinet.extend_from_slice(&size.to_le_bytes());
        cabinet.resize(size as usize, 0);
        assert_eq!(sniff(&cabinet), None, "{size:#x}");
    }
    // The longest header the reader takes is still claimed, and no longer one.
    for (length, claimed) in [(100_000_000_u64, Some(Safetensors)), (100_000_001, None)] {
        let start = [&length.to_le_bytes()[..], br#"{"a":"#].concat();
        assert_eq!(sniff(&start), claimed, "{length}");
    }
}

fn frame(length: u64) -> Vec<u8> {
    [b"\x95" as &[u8], &length.to_le_bytes()].concat()
}

/// CPython's unpickler reading from a file object drops the rest of a frame
/// when a read crosses its end, and reads from after it. It runs the payload of
/// each of these, which read in a line are not pickles that go that far.
#[test]
fn a_read_across_the_end_of_its_frame_claims_the_file() {
    let proto: &[u8] = b"\x80\x04";
    let vectors: [(&str, Vec<u8>); 5] = [
        ("an argument", [proto, &frame(2), b"M\0\0\xff"].concat()),
        (
            "a length",
            [proto, &frame(3), b"X\xff\xff\0\0\0\x000"].concat(),
        ),
        ("a line", [proto, &frame(3), b"Ixx1\n0"].concat()),
        (
            "a nested frame",
            [proto, &frame(10), &frame(4), b"\xffN0N0"].concat(),
        ),
        ("without PROTO", [&frame(2) as &[u8], b"M\0\0\xff"].concat()),
    ];
    for (name, prefix) in vectors {
        let bytes = [&prefix[..], SYSTEM_P0].concat();
        assert_eq!(sniff(&bytes), Some(Pickle), "{name}");
    }
}

/// `pickle.py` imports what `INST` names before it looks for the mark, and
/// takes the last byte off a name line that nothing ends.
#[test]
fn what_pickle_py_imports_for_inst_counts() {
    assert_eq!(sniff(b"iantigravity\nx\n."), Some(Pickle));
    assert_eq!(sniff(b"(S'id'\nios\nsystemX"), Some(Pickle));
    // Text that starts like them: no mark, and no `STOP` follows.
    for text in [b"info\nwarn\n" as &[u8], b"index\nmain", b"info\nwarn\nx"] {
        assert_eq!(sniff(text), None, "{text:?}");
    }
}

/// A protobuf group field.
fn group(field: u64, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    varint(field << 3 | 3, &mut out);
    out.extend_from_slice(body);
    varint(field << 3 | 4, &mut out);
    out
}

/// A model whose graph has `first` before its nodes.
fn onnx_with_graph_start(first: &[u8]) -> Vec<u8> {
    [
        number(1, 8),
        delimited(7, &[first, &graph()].concat()),
        delimited(8, &number(2, 17)),
    ]
    .concat()
}

/// onnxruntime 1.32.0 loads and runs a model with any of these changes.
#[test]
fn onnx_is_claimed_as_protobuf_reads_it() {
    let nested = [number(1, 1), group(2, b"")].concat();
    let mut bios_shaped = [onnx(), delimited(100, &vec![0; 65_000])].concat();
    bios_shaped.resize(0x1_0000, 0);
    let cases: [(&str, Vec<u8>); 7] = [
        ("an unknown field", [onnx(), number(100, 1)].concat()),
        ("a wrong wire type", [onnx(), number(2, 1)].concat()),
        (
            "ir_version again, the last in range",
            [number(1, 0), onnx()].concat(),
        ),
        ("an unknown group", [onnx(), group(100, &nested)].concat()),
        (
            "a graph that starts with an unknown field",
            onnx_with_graph_start(&number(100, 1)),
        ),
        (
            "a graph that starts with a group",
            onnx_with_graph_start(&group(100, &number(1, 1))),
        ),
        ("an unknown field up to 64 KiB", {
            let model = onnx();
            let room = 0x1_0000 - model.len() - 5;
            [model, delimited(100, &vec![0xe9; room])].concat()
        }),
    ];
    for (name, bytes) in cases {
        assert_eq!(sniff(&bytes), Some(Onnx), "{name}");
    }
}

/// More fields than are walked, ahead of the model. No serializer writes one so,
/// and the signature takes no padding for evidence; the analysis, which walks
/// further, still names the file.
#[test]
fn a_padded_onnx_model_is_named_by_analysis_not_by_the_signature() {
    for field in [b"\x12\x00" as &[u8], b"\x48\x00"] {
        let bytes = [&field.repeat(100_001)[..], &onnx()].concat();
        assert_eq!(sniff(&bytes), None, "{field:?}");
        assert_eq!(analyzed_as(&bytes).as_deref(), Some("onnx"), "{field:?}");
    }
}

/// A serializer writes `ir_version` first, so it is met however many fields
/// stand between it and the graph.
#[test]
fn a_version_followed_by_more_fields_than_are_walked_is_claimed() {
    // `onnx()` starts with `ir_version`, two bytes.
    let model = onnx();
    let bytes = [&model[..2], &b"\x12\x00".repeat(100_001), &model[2..]].concat();
    assert_eq!(sniff(&bytes), Some(Onnx));
}

/// `:` is the tag of the graph, and the character after it its length.
#[test]
fn text_that_starts_with_a_colon_is_not_onnx() {
    let banner = [b"::" as &[u8], &[b'*'; 43], b"\r\n"].concat();
    let long_banner = [b"::" as &[u8], &[b'*'; 200], b"\r\n"].concat();
    let texts: [&[u8]; 6] = [
        b":error\r\necho failed\r\nexit /b 1\r\n",
        b":br\nsome ordinary note\n",
        b"::\necho hello\n",
        b":a\ntimeout 5\ngoto a\n",
        &banner,
        &long_banner,
    ];
    for text in texts {
        assert_eq!(sniff(text), None, "{:?}", String::from_utf8_lossy(text));
    }
}

/// `head` followed by zeros up to `len`, none of them held.
struct Zeros {
    head: Vec<u8>,
    len: u64,
}

impl Source for Zeros {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_exact_at(&mut self, offset: u64, buffer: &mut [u8]) -> std::io::Result<()> {
        buffer.fill(0);
        let held = usize::try_from(offset)
            .ok()
            .and_then(|at| self.head.get(at..))
            .unwrap_or_default();
        let count = held.len().min(buffer.len());
        buffer[..count].copy_from_slice(&held[..count]);
        Ok(())
    }
}

/// A sparse file can declare records without end. Past the number that is read,
/// the parse stops and says so, instead of reading one record at a time up to
/// the file's size.
fn assert_the_records_read_are_bounded(tensors: u64, entries: u64, entry_start: &[u8], each: u64) {
    let mut head = b"GGUF\x03\0\0\0".to_vec();
    head.extend_from_slice(&tensors.to_le_bytes());
    head.extend_from_slice(&entries.to_le_bytes());
    head.extend_from_slice(entry_start);
    let len = head.len() as u64 + 10_000_001 * each;
    let report = analyze(&mut Zeros { head, len }, &Options::default()).expect("a report");
    assert_eq!(report.coverage.state, CoverageState::Incomplete);
    let reason = "more than 10,000,000 records are not read";
    assert!(
        report.coverage.reasons.iter().any(|given| given == reason),
        "{:?}",
        report.coverage.reasons
    );
}

/// An entry of zeros: an empty key, type `u8` and value 0, 13 bytes.
#[test]
fn gguf_metadata_entries_past_the_record_bound_are_not_read() {
    assert_the_records_read_are_bounded(0, 10_000_001, b"", 13);
}

/// A tensor of zeros: an empty name, no dimensions, `f32` at offset 0, 24 bytes.
#[test]
fn gguf_tensors_past_the_record_bound_are_not_read() {
    assert_the_records_read_are_bounded(10_000_001, 0, b"", 24);
}

/// One entry, an array of 10,000,001 arrays or strings. An empty array of `u8`
/// is 12 zeros and an empty string 8.
#[test]
fn gguf_array_elements_past_the_record_bound_are_not_read() {
    for (element, each) in [(9_u32, 12), (8, 8)] {
        // An empty key, the type array, the element type and the count.
        let mut start = 0_u64.to_le_bytes().to_vec();
        start.extend_from_slice(&9_u32.to_le_bytes());
        start.extend_from_slice(&element.to_le_bytes());
        start.extend_from_slice(&10_000_001_u64.to_le_bytes());
        assert_the_records_read_are_bounded(0, 1, &start, each);
    }
}

/// Padding is a run of one byte, long enough here to end any walk.
#[test]
fn a_run_of_one_byte_is_no_model() {
    let claimed: Vec<(u8, ModelFormat)> = (0..=u8::MAX)
        .filter_map(|byte| sniff(&vec![byte; 512 * 1024]).map(|format| (byte, format)))
        .collect();
    assert_eq!(claimed, []);
}
