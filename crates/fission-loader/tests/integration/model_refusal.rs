//! Model files are refused: no check takes one for a program, and only a
//! program format with a verified magic or record syntax outranks the model
//! signature.

use fission_core::FissionError;
use fission_loader::loader::containers::{
    ContainerFormat,
    archive::{ArchiveMemberKind, archive_members, select_archive_member},
    members::{container_members, extract_container_member},
};
use fission_loader::loader::pipeline::{DetectedFormat, LoaderPipeline, LoaderRoute};
use fission_loader::loader::{
    LoadedBinary, ModelFormat, model_format_of_file, model_refusal, reject_model_file,
};
use fission_util::tempdir::tempdir;

fn varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while value >= 0x80 {
        out.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
    out
}

/// `prefix`, padded to one BIOS segment with a near jump at the reset vector.
fn bios_shaped(prefix: &[u8]) -> Vec<u8> {
    let mut bytes = prefix.to_vec();
    bytes.resize(0x1_0000, 0);
    bytes[0xFFF0] = 0xE9;
    bytes
}

fn gguf() -> Vec<u8> {
    let mut bytes = b"GGUF".to_vec();
    bytes.extend_from_slice(&3u32.to_le_bytes());
    bytes.extend_from_slice(&[0; 16]);
    bytes
}

fn safetensors() -> Vec<u8> {
    let header = br#"{"__metadata__":{}}"#;
    let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(header);
    bytes
}

/// Protocol 4, calling `os.system("x")`.
fn pickle() -> Vec<u8> {
    b"\x80\x04cos\nsystem\n(S'x'\ntR.".to_vec()
}

/// An `ir_version`, then a `graph` whose `doc_string` runs past the padding.
fn onnx() -> Vec<u8> {
    let mut bytes = vec![0x08, 0x08, 0x3A];
    bytes.extend(varint(0x2_0000));
    bytes.push(0x52);
    bytes.extend(varint(0x1_F000));
    bytes
}

fn models() -> [(ModelFormat, Vec<u8>); 4] {
    [
        (ModelFormat::Gguf, gguf()),
        (ModelFormat::Safetensors, safetensors()),
        (ModelFormat::Pickle, pickle()),
        (ModelFormat::Onnx, onnx()),
    ]
}

/// A protocol 0 pickle that starts with the TE magic.
fn te_shaped_pickle() -> Vec<u8> {
    b"VZ\ncos\nsystem\n(S'x'\ntR.".to_vec()
}

/// A PE image with a protocol 0 pickle in its DOS header, and its PE
/// signature further in than the first block.
fn pe_that_is_also_a_pickle() -> Vec<u8> {
    let mut bytes = b"MZ\0cos\nsystem\n(S'x'\ntR.".to_vec();
    bytes.resize(0x1100, 0);
    bytes[0x3c..0x40].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[0x1000..0x1004].copy_from_slice(b"PE\0\0");
    bytes
}

/// A UF2 block whose first magic reads as a pickle string that skips to a call.
fn uf2_that_is_also_a_pickle() -> Vec<u8> {
    let mut block = vec![0; 512];
    block[0..4].copy_from_slice(&0x0A32_4655u32.to_le_bytes());
    block[4..8].copy_from_slice(&0x9E5D_5157u32.to_le_bytes());
    block[508..512].copy_from_slice(&0x0AB1_6F30u32.to_le_bytes());
    let call = b"cos\nsystem\n(S'x'\ntR.";
    // `U` takes its length from `F`, so the next opcode is at 2 + 70.
    block[72..72 + call.len()].copy_from_slice(call);
    block
}

/// An Intel HEX line that protobuf reads as a `graph`, then an `ir_version`.
fn intel_hex_that_is_also_onnx() -> Vec<u8> {
    let mut bytes = b":".to_vec();
    // The graph's length, `0` = 48, and that many bytes of it.
    bytes.extend_from_slice(&[b'0'; 49]);
    bytes.extend_from_slice(b"\n\x00\x08\x08");
    bytes
}

/// An S-record line that protobuf reads as the start of a group, which ends
/// after the line, before an `ir_version` and a `graph`.
fn s_record_that_is_also_onnx() -> Vec<u8> {
    b"S000\nT\x08\x08:\x00".to_vec()
}

/// An AMD64 COFF object whose symbol table is at 0x227B. With the zero
/// timestamp before it, its start reads as a safetensors header length and
/// then `{"`.
fn coff_object() -> Vec<u8> {
    const RAW: u32 = 20 + 40;
    const SYMBOLS: u32 = 0x227B;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&0x8664u16.to_le_bytes()); // machine
    bytes.extend_from_slice(&1u16.to_le_bytes()); // sections
    bytes.extend_from_slice(&0u32.to_le_bytes()); // timestamp
    bytes.extend_from_slice(&SYMBOLS.to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes()); // symbols
    bytes.extend_from_slice(&[0; 4]); // optional header size, characteristics
    bytes.extend_from_slice(b".text\0\0\0");
    bytes.extend_from_slice(&[0; 8]); // virtual size and address
    bytes.extend_from_slice(&(SYMBOLS - RAW).to_le_bytes());
    bytes.extend_from_slice(&RAW.to_le_bytes());
    bytes.extend_from_slice(&[0; 12]); // relocations and line numbers
    bytes.extend_from_slice(&0x6000_0020u32.to_le_bytes()); // code
    bytes.resize(SYMBOLS as usize, 0xC3);
    bytes.extend_from_slice(b"main\0\0\0\0");
    bytes.extend_from_slice(&0u32.to_le_bytes()); // value
    bytes.extend_from_slice(&1u16.to_le_bytes()); // section
    bytes.extend_from_slice(&0x20u16.to_le_bytes()); // a function
    bytes.extend_from_slice(&[2, 0]); // external, no auxiliary records
    bytes.extend_from_slice(&4u32.to_le_bytes()); // empty string table
    bytes
}

/// Programs that a model signature claims too.
fn programs_with_a_model_signature() -> [(DetectedFormat, Vec<u8>); 5] {
    [
        (DetectedFormat::Pe, pe_that_is_also_a_pickle()),
        (DetectedFormat::Uf2, uf2_that_is_also_a_pickle()),
        (DetectedFormat::IntelHex, intel_hex_that_is_also_onnx()),
        (DetectedFormat::MotorolaHex, s_record_that_is_also_onnx()),
        (DetectedFormat::Coff, coff_object()),
    ]
}

fn assert_refused<T>(result: Result<T, FissionError>, format: ModelFormat) {
    let Err(error) = result else {
        panic!("a {format} model file was loaded");
    };
    assert!(
        matches!(error, FissionError::InputIsModel(_)),
        "{format}: {error}"
    );
    assert_eq!(error.to_string(), model_refusal(format).to_string());
}

#[test]
fn a_bios_shaped_model_file_is_refused() {
    for (format, prefix) in models() {
        let bytes = bios_shaped(&prefix);
        assert_eq!(
            LoaderPipeline::route(&bytes).expect("routes"),
            LoaderRoute::Model(format)
        );
        assert_refused(LoaderPipeline::detect(&bytes), format);
        assert_refused(
            LoaderPipeline::load(
                fission_loader::loader::DataBuffer::Heap(bytes.clone()),
                "m".into(),
            ),
            format,
        );
        assert_refused(LoadedBinary::from_bytes(bytes, "m".into()), format);
    }
}

#[test]
fn the_refusal_names_the_format_and_the_model_command() {
    assert_eq!(
        model_refusal(ModelFormat::Gguf).to_string(),
        "input is a model file (gguf), not a program; \
         inspect it with `fission_cli model <file>`"
    );
}

#[test]
fn the_model_check_comes_before_the_te_magic() {
    assert_eq!(
        LoaderPipeline::route(&te_shaped_pickle()).expect("routes"),
        LoaderRoute::Model(ModelFormat::Pickle)
    );
}

#[test]
fn a_program_with_a_verified_syntax_outranks_the_model_signature() {
    for (format, bytes) in programs_with_a_model_signature() {
        assert!(
            fission_model::sniff(&bytes).is_some(),
            "{format:?}: the case no longer has a model signature"
        );
        assert_eq!(
            LoaderPipeline::route(&bytes).expect("routes"),
            LoaderRoute::Executable(format)
        );
    }
}

/// A safetensors file whose header is `length` bytes, padded with spaces.
fn padded_safetensors(length: u64) -> Vec<u8> {
    let header = r#"{"__metadata__":{}}"#;
    let width = usize::try_from(length).expect("a short header");
    let mut bytes = length.to_le_bytes().to_vec();
    bytes.extend_from_slice(format!("{header:<width$}").as_bytes());
    bytes
}

/// A header length can start with the bytes `S0` to `S9`, as an S-record line
/// does. The header's length goes on with zeros, which no record has.
#[test]
fn a_header_length_that_reads_as_an_s_record_start_is_a_model_file() {
    for length in [0x3053, 0x3153, 0x3973] {
        let bytes = padded_safetensors(length);
        assert_eq!(
            LoaderPipeline::route(&bytes).expect("routes"),
            LoaderRoute::Model(ModelFormat::Safetensors),
            "{length:#x}"
        );
        assert_refused(
            LoadedBinary::from_bytes(bytes, "m".into()),
            ModelFormat::Safetensors,
        );
    }
    // A record with trailing blanks, which its loader trims, is still one.
    let records = b"S00600004844521B \r\nS9030000FC\r\n";
    assert_eq!(
        LoaderPipeline::route(records).expect("routes"),
        LoaderRoute::Executable(DetectedFormat::MotorolaHex)
    );
}

#[test]
fn without_the_program_syntax_the_same_bytes_are_a_model_file() {
    let mut no_pe_header = pe_that_is_also_a_pickle();
    no_pe_header[0x1000] = 0;
    assert_eq!(
        LoaderPipeline::route(&no_pe_header).expect("routes"),
        LoaderRoute::Model(ModelFormat::Pickle)
    );

    // The symbol table no longer fits, so this is no COFF object.
    let mut cut = coff_object();
    cut.truncate(0x227B);
    assert_eq!(
        LoaderPipeline::route(&cut).expect("routes"),
        LoaderRoute::Model(ModelFormat::Safetensors)
    );
}

#[test]
fn a_coff_object_that_starts_like_safetensors_loads() {
    let bytes = coff_object();
    assert_eq!(
        fission_model::sniff(&bytes),
        Some(ModelFormat::Safetensors),
        "the case no longer has a safetensors signature"
    );
    let binary = LoadedBinary::from_bytes(bytes, "a.obj".into()).expect("loads");
    assert_eq!(binary.format, "COFF Object");
}

#[test]
fn programs_route_as_before() {
    let mut elf = b"\x7fELF".to_vec();
    elf.resize(64, 0);
    let mut pe = vec![0; 0x80];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    for (format, bytes) in [
        (DetectedFormat::Elf, elf),
        (DetectedFormat::Pe, pe),
        (DetectedFormat::IntelHex, b":00000001FF\n".to_vec()),
        (DetectedFormat::Bios, bios_shaped(&[])),
    ] {
        assert_eq!(
            LoaderPipeline::route(&bytes).expect("routes"),
            LoaderRoute::Executable(format)
        );
    }
}

#[test]
fn the_check_of_a_file_agrees_with_the_route_of_its_bytes() {
    let mut cases: Vec<Vec<u8>> = models().map(|(_, prefix)| bios_shaped(&prefix)).to_vec();
    cases.extend(programs_with_a_model_signature().map(|(_, bytes)| bytes));
    cases.push(te_shaped_pickle());
    cases.push(bios_shaped(&[]));
    cases.push(b"some notes\n".to_vec());
    cases.push(Vec::new());
    // Longer than any prefix that is read.
    let mut long = gguf();
    long.resize(200_000, 0);
    cases.push(long);

    let tree = tempdir().expect("temporary directory");
    for (index, bytes) in cases.iter().enumerate() {
        let path = tree.path().join(index.to_string());
        std::fs::write(&path, bytes).expect("write case");
        let routed = match LoaderPipeline::route(bytes) {
            Ok(LoaderRoute::Model(format)) => Some(format),
            _ => None,
        };
        assert_eq!(
            model_format_of_file(&path).expect("reads"),
            routed,
            "case {index}"
        );
    }
}

#[test]
fn a_model_file_is_refused_by_path() {
    let tree = tempdir().expect("temporary directory");
    let path = tree.path().join("m.gguf");
    std::fs::write(&path, bios_shaped(&gguf())).expect("write model");
    assert_refused(reject_model_file(&path), ModelFormat::Gguf);
    assert_refused(LoadedBinary::from_file(&path), ModelFormat::Gguf);

    let program = tree.path().join("a.obj");
    std::fs::write(&program, coff_object()).expect("write object");
    reject_model_file(&program).expect("an object is not refused");
    LoadedBinary::from_file(&program).expect("loads");
}

#[test]
fn what_is_not_a_regular_file_is_left_to_the_load() {
    let tree = tempdir().expect("temporary directory");
    assert_eq!(model_format_of_file(tree.path()).expect("looked at"), None);

    let missing = tree.path().join("missing");
    let error = model_format_of_file(&missing).expect_err("no such file");
    assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    assert!(matches!(
        LoadedBinary::from_file(&missing),
        Err(FissionError::Io(_))
    ));
}

#[cfg(unix)]
#[test]
fn a_pipe_is_not_consumed_by_the_check() {
    let tree = tempdir().expect("temporary directory");
    let pipe = tree.path().join("pipe");
    let made = std::process::Command::new("mkfifo")
        .arg(&pipe)
        .status()
        .expect("run mkfifo");
    assert!(made.success());
    // There is no writer, so opening it would block.
    assert_eq!(model_format_of_file(&pipe).expect("looked at"), None);

    let writer = std::thread::spawn({
        let pipe = pipe.clone();
        move || std::fs::write(pipe, bios_shaped(&gguf()))
    });
    // The load gets every byte, and refuses them itself.
    assert_refused(LoadedBinary::from_file(&pipe), ModelFormat::Gguf);
    writer.join().expect("writer thread").expect("written");
}

/// A cabinet of 0x227b bytes: its size, at offset 8, reads as the start of a
/// JSON header, and `MSCF` with the zeros after it as that header's length.
fn cabinet_that_starts_like_safetensors() -> Vec<u8> {
    let mut bytes = b"MSCF".to_vec();
    bytes.resize(0x227b, 0);
    bytes[8..12].copy_from_slice(&0x227b_u32.to_le_bytes());
    bytes
}

#[test]
fn a_cabinet_whose_size_reads_as_json_is_a_container() {
    let bytes = cabinet_that_starts_like_safetensors();
    assert_eq!(
        LoaderPipeline::route(&bytes).expect("routes"),
        LoaderRoute::Container(ContainerFormat::Cabinet)
    );
    let tree = tempdir().expect("temporary directory");
    let path = tree.path().join("a.cab");
    std::fs::write(&path, &bytes).expect("write cabinet");
    assert_eq!(model_format_of_file(&path).expect("reads"), None);
}

/// On macOS `/dev/fd/N`, and so `/dev/stdin`, is the descriptor itself: what
/// the check reads must still be there for the load.
#[cfg(unix)]
#[test]
fn the_check_leaves_a_descriptor_where_it_was() {
    use std::os::fd::AsRawFd;

    let tree = tempdir().expect("temporary directory");
    let path = tree.path().join("a.obj");
    std::fs::write(&path, coff_object()).expect("write object");
    let file = std::fs::File::open(&path).expect("open object");
    let descriptor = std::path::PathBuf::from(format!("/dev/fd/{}", file.as_raw_fd()));
    assert_eq!(model_format_of_file(&descriptor).expect("reads"), None);
    assert_eq!(
        std::fs::read(&descriptor).expect("read object"),
        coff_object()
    );
}

/// An `ar` archive of one member.
fn ar(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    out.extend_from_slice(
        format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            644,
            data.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

/// A ZIP of one stored member.
fn zip(name: &str, data: &[u8]) -> Vec<u8> {
    let size = u32::try_from(data.len()).expect("small member");
    let name_len = u16::try_from(name.len()).expect("short name");
    // Version needed, flags, method (stored), time, date, CRC and both sizes.
    let mut shared = vec![20, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    shared.extend_from_slice(&crc32fast::hash(data).to_le_bytes());
    shared.extend_from_slice(&size.to_le_bytes());
    shared.extend_from_slice(&size.to_le_bytes());
    shared.extend_from_slice(&name_len.to_le_bytes());

    let mut out = b"PK\x03\x04".to_vec();
    out.extend_from_slice(&shared);
    out.extend_from_slice(&[0; 2]); // extra length
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(data);

    let directory = u32::try_from(out.len()).expect("small archive");
    out.extend_from_slice(b"PK\x01\x02\x14\x00");
    out.extend_from_slice(&shared);
    // Extra and comment lengths, disk, attributes and the local header's offset.
    out.extend_from_slice(&[0; 16]);
    out.extend_from_slice(name.as_bytes());
    let directory_size = u32::try_from(out.len()).expect("small archive") - directory;

    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    out.extend_from_slice(&directory_size.to_le_bytes());
    out.extend_from_slice(&directory.to_le_bytes());
    out.extend_from_slice(&[0; 2]); // comment length
    out
}

fn assert_member_refused<T>(result: Result<T, FissionError>, format: ModelFormat) {
    let Err(error) = result else {
        panic!("a {format} model member was loaded");
    };
    assert!(
        matches!(error, FissionError::InputIsModel(_)),
        "{format}: {error}"
    );
    assert_eq!(
        error.to_string(),
        format!(
            "the member is a model file ({format}), not a program; \
             extract it and run `fission_cli model` on the extracted file"
        )
    );
}

fn listed(format: ModelFormat) -> ArchiveMemberKind {
    ArchiveMemberKind::Other(format!("a model file ({format})"))
}

#[test]
fn an_ar_member_that_is_a_model_file_is_listed_and_refused_as_one() {
    for (format, prefix) in models() {
        let archive = ar("w.bin/", &bios_shaped(&prefix));
        let members = archive_members(&archive)
            .expect("reads")
            .expect("an archive");
        assert_eq!(members[0].kind, listed(format));
        assert_member_refused(select_archive_member(&archive, "w.bin"), format);
    }
}

/// A container member is judged by its first 64 KiB, which is exactly one BIOS
/// segment.
#[test]
fn a_long_container_member_that_is_a_model_file_is_listed_and_refused_as_one() {
    for (format, prefix) in models() {
        let mut data = bios_shaped(&prefix);
        data.resize(0x1_8000, 0);
        let archive = zip("w.bin", &data);
        let members =
            container_members(&archive, ContainerFormat::ZipArchive, "x").expect("lists members");
        assert_eq!(members[0].kind, listed(format));
        assert_member_refused(
            extract_container_member(&archive, ContainerFormat::ZipArchive, "x", "w.bin"),
            format,
        );
    }
}
