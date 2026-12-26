//! TypeDB FPK kind 21 consumed during decompilation from a resource bundle:
//! prototypes supply function signature hints and named structs supply field
//! names for pointer-based aggregate recovery.

use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    cli_with_env(args, &[])
}

fn cli_with_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(args)
        .env_remove("FISSION_CONTRACT")
        .env_remove("FISSION_SIGNATURE_PATH")
        .env_remove("FISSION_FKB_GENERATION")
        .env_remove("FISSION_FKB_IMAGE_ROOT")
        .env_remove("FISSION_KNOWLEDGE_PROVENANCE")
        .env_remove("FISSION_KNOWLEDGE_PROVENANCE_LEGACY")
        .envs(envs.iter().copied())
        .output()
        .expect("run fission_cli")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "not json ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn envelope(dataset: &str) -> Value {
    json!({
        "schema_version": 1,
        "dataset": dataset,
        "library": {"name": "test", "version": "1", "license": "MIT"},
        "target": {
            "architecture": "x86_64",
            "os": "linux",
            "abi": "sysv",
            "endianness": "little",
            "pointer_bits": 64
        },
        "build": {
            "compiler": "gcc",
            "compiler_version": "13.3.0",
            "optimization": "O2",
            "flags": ["-g", "-O2"]
        },
        "objects": ["fixture.o"],
        "structural_sha256": "0".repeat(64),
        "layout_sha256": "0".repeat(64)
    })
}

fn with_envelope(dataset: &str, fields: Value) -> String {
    let mut value = envelope(dataset);
    for (key, field) in fields.as_object().expect("object fields") {
        value[key] = field.clone();
    }
    value.to_string()
}

/// `ground_truth_fixture.elf` has `list_len` at 0x2014b0 (size 38), with
/// `.text` mapped at 0x201000 from file offset 0.
#[test]
fn decomp_uses_typedb_prototypes_and_struct_field_hints() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-dir/fixtures/ground_truth_fixture.elf");
    let image = std::fs::read(&fixture).expect("read fixture");
    let code = &image[0x4b0..0x4b0 + 38];
    let hash = hex(&fission_util::sha256::sha256(code));

    let function = with_envelope(
        "functions/test/1/linux-x86_64-gcc-13.3.0/O2",
        json!({
            "object": "fixture.o",
            "symbol": "list_len",
            "binding": "global",
            "address": 0,
            "size": 38,
            "source": {"file": "fixture.c", "line": 40},
            "code_sha256": hash,
            "normalized_code_sha256": hash,
            "relocation_count": 0,
            "relocations": []
        }),
    );
    let function_pack = fission_signatures::fpk::pack_with(
        &[format!("list_len|{function}")],
        fission_signatures::functiondb::FUNCTION_FPK_KIND,
        fission_signatures::fpk::CODEC_ZLIB,
        0,
        64 * 1024,
    );

    let struct_type = with_envelope(
        "types/test/1/linux-x86_64-gcc-13.3.0/O2",
        json!({
            "type_id": "type:test:1:linux-x86_64:struct:node",
            "kind": "struct",
            "qualified_name": "node",
            "layout": {"size": 16, "alignment": 8, "alignment_source": "inferred"},
            "fields": [
                {"name": "next", "type": "struct node*", "canonical_type": "ptr(struct:node)", "offset": 0, "size": 8},
                {"name": "value", "type": "int", "canonical_type": "i32", "offset": 8, "size": 4}
            ],
            "enumerators": [],
            "underlying_type": null,
            "underlying_type_canonical": null,
            "return_type": null,
            "return_type_canonical": null,
            "parameters": [],
            "variadic": false,
            "associated_function_ids": [],
            "source": {"file": "fixture.c", "line": 12}
        }),
    );
    let prototype = with_envelope(
        "types/test/1/linux-x86_64-gcc-13.3.0/O2",
        json!({
            "type_id": "type:test:1:linux-x86_64:prototype:list_len",
            "kind": "prototype",
            "qualified_name": "list_len",
            "layout": {"size": 0, "alignment": 0, "alignment_source": "none"},
            "fields": [],
            "enumerators": [],
            "underlying_type": null,
            "underlying_type_canonical": null,
            "return_type": "int",
            "return_type_canonical": "i32",
            "parameters": [
                {"name": "head", "type": "const struct node*", "canonical_type": "ptr(const(struct:node))"}
            ],
            "variadic": false,
            "associated_function_ids": ["function:test:1:linux-x86_64:fixture.o:list_len"],
            "source": {"file": "fixture.h", "line": 1}
        }),
    );
    let type_pack = fission_signatures::fpk::pack_with(
        &[
            format!("type:test:1:linux-x86_64:struct:node|{struct_type}"),
            format!("type:test:1:linux-x86_64:prototype:list_len|{prototype}"),
        ],
        fission_signatures::typedb::TYPE_FPK_KIND,
        fission_signatures::fpk::CODEC_ZLIB,
        0,
        64 * 1024,
    );

    let root = fission_util::tempdir::tempdir().expect("temp root");
    let functions_dir = root
        .path()
        .join("databases/functions/test/1/linux-x86_64-gcc-13.3.0/O2");
    std::fs::create_dir_all(&functions_dir).expect("create FunctionDB dir");
    std::fs::write(functions_dir.join("functions.fpk"), function_pack)
        .expect("write FunctionDB FPK");
    let types_dir = root
        .path()
        .join("databases/types/test/1/linux-x86_64-gcc-13.3.0/O2");
    std::fs::create_dir_all(&types_dir).expect("create TypeDB dir");
    std::fs::write(types_dir.join("types.fpk"), type_pack).expect("write TypeDB FPK");
    let root_arg = root.path().to_string_lossy().into_owned();

    let status = cli(&[
        "--resource-root",
        &root_arg,
        "resources",
        "status",
        "--json",
    ]);
    assert_eq!(status.status.code(), Some(0), "{status:?}");
    let status = json(&status);
    assert_eq!(status["resources"]["types_present"], true, "{status}");
    assert!(
        status["resources"]["types_dir"]
            .as_str()
            .is_some_and(|dir| dir.ends_with("databases/types")),
        "{status}"
    );

    let fixture_arg = fixture.to_string_lossy().into_owned();
    let output = cli(&[
        "--resource-root",
        &root_arg,
        "--no-db",
        "decomp",
        &fixture_arg,
        "--addr",
        "0x2014b0",
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let body = json(&output);
    let code = body[0]["code"].as_str().expect("decompiled code");
    assert!(
        code.contains("int list_len(const struct node* head)"),
        "TypeDB prototype not applied:\n{code}"
    );
    assert!(
        code.contains("head->next") && code.contains("next;") && code.contains("value;"),
        "TypeDB struct field hints not applied:\n{code}"
    );
    assert!(
        body[0].get("knowledge_provenance").is_none(),
        "legacy-only run must keep the existing JSON shape"
    );

    // FreshBench's legacy/FKB ablation opts in to legacy provenance records
    // without changing the decompiled code or the default JSON shape.
    let opt_in = cli_with_env(
        &[
            "--resource-root",
            &root_arg,
            "--no-db",
            "decomp",
            &fixture_arg,
            "--addr",
            "0x2014b0",
            "--json",
        ],
        &[("FISSION_KNOWLEDGE_PROVENANCE_LEGACY", "1")],
    );
    assert_eq!(opt_in.status.code(), Some(0), "{opt_in:?}");
    let opt_in_body = json(&opt_in);
    assert_eq!(opt_in_body[0]["code"], body[0]["code"]);
    let records = opt_in_body[0]["knowledge_provenance"]
        .as_array()
        .expect("legacy provenance opt-in emits knowledge_provenance");
    let find = |kind: &str, status: &str, name: &str, source: &str| {
        records
            .iter()
            .find(|record| {
                record["kind"] == kind
                    && record["status"] == status
                    && record["name"] == name
                    && record["source"] == source
            })
            .unwrap_or_else(|| panic!("missing {kind}/{status}/{name}/{source}: {records:?}"))
    };
    let name = find("function_name", "applied", "list_len", "legacy_functiondb");
    assert_eq!(name["location"], "function_name");
    let prototype = find("prototype", "applied", "list_len", "legacy_typedb");
    assert!(
        prototype["applications"]
            .as_array()
            .is_some_and(|sites| !sites.is_empty()),
        "legacy prototype application sites missing: {prototype}"
    );
    let fields = find("struct_fields", "applied", "node", "legacy_typedb");
    assert!(
        fields["applications"]
            .as_array()
            .is_some_and(|sites| !sites.is_empty()),
        "legacy struct application sites missing: {fields}"
    );
    assert!(prototype.get("provenance").is_none());
}

/// Same `list_len` fixture and expected reconstruction as the legacy TypeDB
/// test, but sourced from an FKB generation directory via
/// `FISSION_FKB_GENERATION` with no legacy databases installed.
#[test]
fn decomp_uses_fkb_prototypes_and_struct_field_hints() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ground_truth_fixture_linux.elf");
    let generation =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fkb-list-len-generation");
    assert!(generation.join("generation.json").is_file());
    let root = fission_util::tempdir::tempdir().expect("temp root");
    let root_arg = root.path().to_string_lossy().into_owned();
    let fixture_arg = fixture.to_string_lossy().into_owned();
    let generation_arg = generation.to_string_lossy().into_owned();

    let output = cli_with_env(
        &[
            "--resource-root",
            &root_arg,
            "--no-db",
            "decomp",
            &fixture_arg,
            "--addr",
            "0x2014b0",
            "--json",
        ],
        &[("FISSION_FKB_GENERATION", &generation_arg)],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let body = json(&output);
    let code = body[0]["code"].as_str().expect("decompiled code");
    assert!(
        code.contains("int list_len(const struct node* head)"),
        "FKB prototype not applied:\n{code}"
    );
    assert!(
        code.contains("head->next") && code.contains("next;") && code.contains("value;"),
        "FKB struct field hints not applied:\n{code}"
    );

    let records = body[0]["knowledge_provenance"]
        .as_array()
        .expect("FKB run emits knowledge_provenance");
    let find = |kind: &str, status: &str, name: &str| {
        records
            .iter()
            .find(|record| {
                record["kind"] == kind && record["status"] == status && record["name"] == name
            })
            .unwrap_or_else(|| panic!("missing {kind}/{status}/{name} record: {records:?}"))
    };
    for (kind, name) in [
        ("function_name", "list_len"),
        ("prototype", "list_len"),
        ("struct_fields", "node"),
    ] {
        let candidate = find(kind, "candidate", name);
        assert_eq!(candidate["source"], "fkb");
        assert!(candidate.get("provenance").is_some());
    }
    let prototype = find("prototype", "applied", "list_len");
    assert_eq!(prototype["location"], "function_signature");
    let provenance = &prototype["provenance"];
    assert!(
        provenance["generation_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("phase1/mini/"))
    );
    assert_eq!(
        provenance["generation_manifest_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert!(
        provenance["entity_id"]
            .as_str()
            .unwrap()
            .starts_with("typelayout:")
    );
    assert_eq!(provenance["claims"].as_array().unwrap().len(), 1);
    assert_eq!(
        provenance["claims"][0]["claim_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert_eq!(
        provenance["claims"][0]["record_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    assert!(!provenance["evidence_refs"].as_array().unwrap().is_empty());
    assert!(
        !provenance["attestation_refs"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(!provenance["target_context"].as_array().unwrap().is_empty());
    assert_eq!(provenance["trust"]["verification"], "tested");
    assert_eq!(provenance["trust"]["consumer_policy"], "strong_hint");
    assert!(
        prototype["structural_provenance"]["entity_id"]
            .as_str()
            .is_some_and(|id| id.starts_with("typedef:"))
    );

    let struct_fields = find("struct_fields", "applied", "node");
    assert_eq!(struct_fields["location"], "struct_fields:node");
    assert!(
        struct_fields["provenance"]["claims"]
            .as_array()
            .unwrap()
            .len()
            == 1
    );
    assert!(
        struct_fields["structural_provenance"]["claims"]
            .as_array()
            .unwrap()
            .len()
            == 1
    );

    // Provenance collection is observational: disabling it must not change
    // the decompiled code, and must omit the new JSON field.
    let disabled = cli_with_env(
        &[
            "--resource-root",
            &root_arg,
            "--no-db",
            "decomp",
            &fixture_arg,
            "--addr",
            "0x2014b0",
            "--json",
        ],
        &[
            ("FISSION_FKB_GENERATION", &generation_arg),
            ("FISSION_KNOWLEDGE_PROVENANCE", "0"),
        ],
    );
    assert_eq!(disabled.status.code(), Some(0), "{disabled:?}");
    let disabled_body = json(&disabled);
    assert_eq!(disabled_body[0]["code"], body[0]["code"]);
    assert!(disabled_body[0].get("knowledge_provenance").is_none());
}

#[test]
fn decomp_takes_typedb_typedefs_only_where_widths_agree() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-dir/fixtures/ground_truth_fixture.elf");
    let image = std::fs::read(&fixture).expect("read fixture");
    let code = &image[0x4b0..0x4b0 + 38];
    let hash = hex(&fission_util::sha256::sha256(code));

    let function = with_envelope(
        "functions/test/1/linux-x86_64-gcc-13.3.0/O2",
        json!({
            "object": "fixture.o",
            "symbol": "list_len",
            "binding": "global",
            "address": 0,
            "size": 38,
            "source": {"file": "fixture.c", "line": 40},
            "code_sha256": hash,
            "normalized_code_sha256": hash,
            "relocation_count": 0,
            "relocations": []
        }),
    );
    let function_pack = fission_signatures::fpk::pack_with(
        &[format!("list_len|{function}")],
        fission_signatures::functiondb::FUNCTION_FPK_KIND,
        fission_signatures::fpk::CODEC_ZLIB,
        0,
        64 * 1024,
    );

    let typedef_entry = |name: &str, underlying: &str, canonical: &str, size: u64| {
        (
            format!("type:test:1:linux-x86_64:typedef:{name}"),
            with_envelope(
                "types/test/1/linux-x86_64-gcc-13.3.0/O2",
                json!({
                    "type_id": format!("type:test:1:linux-x86_64:typedef:{name}"),
                    "kind": "typedef",
                    "qualified_name": name,
                    "layout": {"size": size, "alignment": size, "alignment_source": "inferred"},
                    "fields": [],
                    "enumerators": [],
                    "underlying_type": underlying,
                    "underlying_type_canonical": canonical,
                    "return_type": null,
                    "return_type_canonical": null,
                    "parameters": [],
                    "variadic": false,
                    "associated_function_ids": [],
                    "source": {"file": "fixture.h", "line": 1}
                }),
            ),
        )
    };
    let struct_type = with_envelope(
        "types/test/1/linux-x86_64-gcc-13.3.0/O2",
        json!({
            "type_id": "type:test:1:linux-x86_64:struct:node",
            "kind": "struct",
            "qualified_name": "node",
            "layout": {"size": 16, "alignment": 8, "alignment_source": "inferred"},
            "fields": [
                {"name": "next", "type": "struct node*", "canonical_type": "ptr(struct:node)", "offset": 0, "size": 8},
                {"name": "value", "type": "int", "canonical_type": "i32", "offset": 8, "size": 4}
            ],
            "enumerators": [],
            "underlying_type": null,
            "underlying_type_canonical": null,
            "return_type": null,
            "return_type_canonical": null,
            "parameters": [],
            "variadic": false,
            "associated_function_ids": [],
            "source": {"file": "fixture.c", "line": 12}
        }),
    );
    let prototype = with_envelope(
        "types/test/1/linux-x86_64-gcc-13.3.0/O2",
        json!({
            "type_id": "type:test:1:linux-x86_64:prototype:list_len",
            "kind": "prototype",
            "qualified_name": "list_len",
            "layout": {"size": 0, "alignment": 0, "alignment_source": "none"},
            "fields": [],
            "enumerators": [],
            "underlying_type": null,
            "underlying_type_canonical": null,
            "return_type": "count_t",
            "return_type_canonical": "u64",
            "parameters": [
                {"name": "head", "type": "node_ptr", "canonical_type": "ptr(struct:node)"}
            ],
            "variadic": false,
            "associated_function_ids": ["function:test:1:linux-x86_64:fixture.o:list_len"],
            "source": {"file": "fixture.h", "line": 2}
        }),
    );
    let mut records = vec![
        format!("type:test:1:linux-x86_64:prototype:list_len|{prototype}"),
        format!("type:test:1:linux-x86_64:struct:node|{struct_type}"),
    ];
    for (id, body) in [
        typedef_entry("uLong_like", "long unsigned int", "u64", 8),
        typedef_entry("count_t", "uLong_like", "u64", 8),
        typedef_entry("node_t", "struct node", "struct:node", 16),
        typedef_entry("node_ptr", "node_t*", "ptr(struct:node)", 8),
    ] {
        records.push(format!("{id}|{body}"));
    }
    let type_pack = fission_signatures::fpk::pack_with(
        &records,
        fission_signatures::typedb::TYPE_FPK_KIND,
        fission_signatures::fpk::CODEC_ZLIB,
        0,
        64 * 1024,
    );

    let root = fission_util::tempdir::tempdir().expect("temp root");
    let functions_dir = root
        .path()
        .join("databases/functions/test/1/linux-x86_64-gcc-13.3.0/O2");
    std::fs::create_dir_all(&functions_dir).expect("create FunctionDB dir");
    std::fs::write(functions_dir.join("functions.fpk"), function_pack)
        .expect("write FunctionDB FPK");
    let types_dir = root
        .path()
        .join("databases/types/test/1/linux-x86_64-gcc-13.3.0/O2");
    std::fs::create_dir_all(&types_dir).expect("create TypeDB dir");
    std::fs::write(types_dir.join("types.fpk"), type_pack).expect("write TypeDB FPK");
    let root_arg = root.path().to_string_lossy().into_owned();
    let fixture_arg = fixture.to_string_lossy().into_owned();

    let output = cli(&[
        "--resource-root",
        &root_arg,
        "--no-db",
        "decomp",
        &fixture_arg,
        "--addr",
        "0x2014b0",
        "--json",
    ]);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let body = json(&output);
    let code = body[0]["code"].as_str().expect("decompiled code");
    let pos = |needle: &str| {
        code.find(needle)
            .unwrap_or_else(|| panic!("missing {needle:?} in:\n{code}"))
    };
    // The output never defines `struct node`, so the chain ends at the layout
    // the database records for it.
    assert!(pos("typedef struct s16 node_t;") < pos("typedef node_t * node_ptr;"));
    assert!(code.contains("count_t list_len(node_ptr head)"), "{code}");
    // The database's `count_t` is 64 bits wide and the recovered return value
    // is an `int`, so that chain is not taken.
    assert!(code.contains("typedef int count_t;"), "{code}");
    assert!(!code.contains("uLong_like"), "{code}");
}

/// A followed typedef name is checked against one function, and `--project`
/// keeps one declaration per name for all of them. In
/// `typedb_project_x86_64.so` (source beside it) `gzclose` stores through
/// offset 8 of its parameter, which the `gzFile` struct typedef can spell,
/// and `gzeof` indexes the same type as `long *`, which it cannot: under
/// `gzclose`'s declaration the index would step by the size of the struct.
#[test]
fn decomp_project_takes_no_typedb_typedefs() {
    let prototype = |name: &str| {
        let id = format!("type:test:1:linux-x86_64:prototype:{name}");
        let body = with_envelope(
            "types/test/1/linux-x86_64-gcc-13.3.0/O2",
            json!({
                "type_id": id,
                "kind": "prototype",
                "qualified_name": name,
                "layout": {"size": 0, "alignment": 0, "alignment_source": "none"},
                "fields": [],
                "enumerators": [],
                "underlying_type": null,
                "underlying_type_canonical": null,
                "return_type": "int",
                "return_type_canonical": "i32",
                "parameters": [
                    {"name": "file", "type": "gzFile", "canonical_type": "ptr(struct:gzFile_s)"}
                ],
                "variadic": false,
                "associated_function_ids": [],
                "source": {"file": "fixture.h", "line": 1}
            }),
        );
        format!("{id}|{body}")
    };
    let record = |id: &str, fields: Value| {
        let body = with_envelope("types/test/1/linux-x86_64-gcc-13.3.0/O2", fields);
        format!("{id}|{body}")
    };
    let records = [
        prototype("gzclose"),
        prototype("gzeof"),
        record(
            "type:test:1:linux-x86_64:struct:gzFile_s",
            json!({
                "type_id": "type:test:1:linux-x86_64:struct:gzFile_s",
                "kind": "struct",
                "qualified_name": "gzFile_s",
                "layout": {"size": 24, "alignment": 8, "alignment_source": "inferred"},
                "fields": [
                    {"name": "have", "type": "unsigned int", "canonical_type": "u32", "offset": 0, "size": 4},
                    {"name": "next", "type": "unsigned char*", "canonical_type": "ptr(u8)", "offset": 8, "size": 8},
                    {"name": "pos", "type": "long int", "canonical_type": "i64", "offset": 16, "size": 8}
                ],
                "enumerators": [],
                "underlying_type": null,
                "underlying_type_canonical": null,
                "return_type": null,
                "return_type_canonical": null,
                "parameters": [],
                "variadic": false,
                "associated_function_ids": [],
                "source": {"file": "fixture.h", "line": 1}
            }),
        ),
        record(
            "type:test:1:linux-x86_64:typedef:gzFile",
            json!({
                "type_id": "type:test:1:linux-x86_64:typedef:gzFile",
                "kind": "typedef",
                "qualified_name": "gzFile",
                "layout": {"size": 8, "alignment": 8, "alignment_source": "inferred"},
                "fields": [],
                "enumerators": [],
                "underlying_type": "struct gzFile_s *",
                "underlying_type_canonical": "ptr(struct:gzFile_s)",
                "return_type": null,
                "return_type_canonical": null,
                "parameters": [],
                "variadic": false,
                "associated_function_ids": [],
                "source": {"file": "fixture.h", "line": 1}
            }),
        ),
    ];
    let resource_root = |records: &[String]| {
        let pack = fission_signatures::fpk::pack_with(
            records,
            fission_signatures::typedb::TYPE_FPK_KIND,
            fission_signatures::fpk::CODEC_ZLIB,
            0,
            64 * 1024,
        );
        let root = fission_util::tempdir::tempdir().expect("temp root");
        let types_dir = root
            .path()
            .join("databases/types/test/1/linux-x86_64-gcc-13.3.0/O2");
        std::fs::create_dir_all(&types_dir).expect("create TypeDB dir");
        std::fs::write(types_dir.join("types.fpk"), pack).expect("write TypeDB FPK");
        root
    };
    // The same database without its one typedef record.
    let with_typedef = resource_root(&records);
    let without_typedef = resource_root(&records[..records.len() - 1]);

    let fixture =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/typedb_project_x86_64.so");
    let decomp = |root: &std::path::Path, selection: &[&str]| {
        let root = root.to_string_lossy();
        let fixture = fixture.to_string_lossy();
        let mut args = vec!["--resource-root", &root, "--no-db", "decomp", &fixture];
        args.extend_from_slice(selection);
        let output = cli(&args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        String::from_utf8(output.stdout).expect("utf-8 output")
    };

    // On its own `gzclose` does take the typedef.
    let alone = decomp(with_typedef.path(), &["--addr", "0x12e0"]);
    assert!(alone.contains("typedef struct s24 * gzFile;"), "{alone}");

    let project = decomp(with_typedef.path(), &["--project"]);
    assert!(project.contains("int gzeof(gzFile file)"), "{project}");
    assert_eq!(project, decomp(without_typedef.path(), &["--project"]));
}

/// The answer for `list_len` in the ground-truth fixture, with no knowledge
/// but the FKB that `envs` names.
fn decomp_list_len(envs: &[(&str, &str)]) -> Output {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ground_truth_fixture_linux.elf");
    let root = fission_util::tempdir::tempdir().expect("temp root");
    cli_with_env(
        &[
            "--resource-root",
            &root.path().to_string_lossy(),
            "--no-db",
            "decomp",
            &fixture.to_string_lossy(),
            "--addr",
            "0x2014b0",
            "--json",
        ],
        envs,
    )
}

#[test]
fn decomp_answers_the_same_from_an_fpk3_image() {
    let generation =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fkb-list-len-generation");
    let image = fission_kb::fpk3::writer::write_generation(&generation, &Default::default())
        .expect("image of the test generation");
    let directory = fission_util::tempdir::tempdir().expect("temp image");
    let path = directory.path().join("list-len.fpk3");
    std::fs::write(&path, &image.bytes).expect("write the image");
    let (path, root) = (path.to_string_lossy(), hex(&image.root_sha256));
    let answer = |envs: &[(&str, &str)]| {
        let output = decomp_list_len(envs);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let answer = json(&output)[0].clone();
        (
            answer["code"].clone(),
            answer["knowledge_provenance"].clone(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };

    let expected = answer(&[("FISSION_FKB_GENERATION", &generation.to_string_lossy())]);
    assert!(expected.0.as_str().unwrap().contains("struct node* head"));
    assert!(!expected.1.as_array().unwrap().is_empty());
    let pinned = answer(&[
        ("FISSION_FKB_GENERATION", &path),
        ("FISSION_FKB_IMAGE_ROOT", &root),
    ]);
    assert_eq!((&pinned.0, &pinned.1), (&expected.0, &expected.1));
    let unpinned = answer(&[("FISSION_FKB_GENERATION", &path)]);
    assert_eq!((&unpinned.0, &unpinned.1), (&expected.0, &expected.1));

    // An image with another root gives no knowledge, and the user hears why.
    let refused = answer(&[
        ("FISSION_FKB_GENERATION", &path),
        ("FISSION_FKB_IMAGE_ROOT", &"0".repeat(64)),
    ]);
    assert!(!refused.0.as_str().unwrap().contains("struct node* head"));
    assert!(
        refused.2.contains("Ignoring the knowledge base"),
        "{}",
        refused.2
    );
}

/// `fkb_windows_x86_64.exe` has no symbols. `fkb_mix` is at 0x140001000, and a
/// names-only image built from the library that holds it gives it its name.
#[test]
fn decomp_names_a_windows_function_from_a_names_only_image() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let library = std::fs::read(fixtures.join("fkb_windows_x86_64.lib")).expect("read library");
    let image = fission_kb::names::build(&[fission_kb::names::Input {
        library: "fixture".to_string(),
        version: "1".to_string(),
        file: "fkb_windows_x86_64.lib".to_string(),
        data: library,
    }])
    .expect("build names image");
    let root = fission_util::tempdir::tempdir().expect("temp root");
    let image_path = root.path().join("names.fpk3");
    std::fs::write(&image_path, &image.image).expect("write image");
    let root_arg = root.path().to_string_lossy().into_owned();
    let image_arg = image_path.to_string_lossy().into_owned();
    let fixture_arg = fixtures
        .join("fkb_windows_x86_64.exe")
        .to_string_lossy()
        .into_owned();
    let args = [
        "--resource-root",
        &root_arg,
        "--no-db",
        "decomp",
        &fixture_arg,
        "--addr",
        "0x140001000",
        "--json",
    ];

    let without = cli(&args);
    let with = cli_with_env(&args, &[("FISSION_FKB_GENERATION", &image_arg)]);

    assert_eq!(without.status.code(), Some(0), "{without:?}");
    assert_eq!(with.status.code(), Some(0), "{with:?}");
    let code = |output: &Output| json(output)[0]["code"].as_str().unwrap().to_string();
    assert!(!code(&without).contains("fkb_mix"), "{}", code(&without));
    assert!(code(&with).contains("fkb_mix"), "{}", code(&with));
}
