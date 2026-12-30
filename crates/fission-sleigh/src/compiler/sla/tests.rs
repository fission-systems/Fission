use std::collections::BTreeMap;

use super::*;
use crate::compiler::{CompiledOperandSpec, CompiledSlaDecodeStatus, CompiledSpaceRef};
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::Write;

/// A language's compiled `.sla`, as production resolves it (compiled from the
/// spec source and checked against `compiled.sha256`). Failing to resolve is
/// a broken checkout, so it fails rather than skipping.
fn packaged_sla_path(processor: &str, name: &str) -> PathBuf {
    let entry = name.strip_suffix(".sla").unwrap_or(name);
    crate::compiler::sla_for_language(processor, entry)
        .unwrap_or_else(|e| panic!("{processor}/{name}: {e:#}"))
}

#[test]
fn decodes_ghidra_sla_header_and_zlib_payload() {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(b"template-payload").unwrap();
    let compressed = encoder.finish().unwrap();
    let mut artifact = Vec::from(&b"sla\x04"[..]);
    artifact.extend(compressed);

    let decoded = decode_compiled_sla(PathBuf::from("x86-64.sla"), &artifact).unwrap();
    assert_eq!(decoded.version, 4);
    assert_eq!(decoded.payload, b"template-payload");
}

#[test]
fn rejects_non_sla_artifact() {
    let err = decode_compiled_sla(PathBuf::from("x86-64.slaspec"), b"not-sla")
        .expect_err("slaspec text must not be treated as compiled SLEIGH");
    assert!(err.to_string().contains("missing sla magic"));
}

#[test]
fn packed_parser_rejects_oversized_integer_attributes() {
    let mut payload = vec![
        packed::packed::ELEMENT_START | 1,
        packed::packed::ATTRIBUTE | 1,
        (packed::packed::TYPECODE_UNSIGNEDINT << packed::packed::TYPECODE_SHIFT) | 10,
    ];
    payload.extend([packed::packed::RAWDATA_MASK; 10]);
    payload.push(packed::packed::ELEMENT_END | 1);

    let mut parser = PackedParser::new(&payload);
    let err = match parser.parse_root() {
        Ok(_) => panic!("packed integer wider than u64 must fail"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("packed integer exceeds u64"));
}

fn packed_attr_payload(attr_type: u8, integer: u64) -> Vec<u8> {
    let mut groups = Vec::new();
    let mut seen_nonzero = false;
    for shift in [63u32, 56, 49, 42, 35, 28, 21, 14, 7, 0] {
        let group = ((integer >> shift) & u64::from(packed::packed::RAWDATA_MASK)) as u8;
        if group != 0 || seen_nonzero {
            groups.push(group);
            seen_nonzero = true;
        }
    }
    if groups.is_empty() {
        groups.push(0);
    }
    let len = u8::try_from(groups.len()).expect("u64 packed integer uses at most ten groups");
    let mut payload = vec![
        packed::packed::ELEMENT_START | 1,
        packed::packed::ATTRIBUTE | 1,
        (attr_type << packed::packed::TYPECODE_SHIFT) | len,
    ];
    payload.extend(groups);
    payload.push(packed::packed::ELEMENT_END | 1);
    payload
}

#[test]
fn packed_parser_checks_signed_integer_range() {
    let payload = packed_attr_payload(packed::packed::TYPECODE_SIGNEDINT_POSITIVE, 1u64 << 63);
    let mut parser = PackedParser::new(&payload);
    let err = match parser.parse_root() {
        Ok(_) => panic!("positive signed integer above i64::MAX must fail"),
        Err(err) => err,
    };
    assert!(err
        .to_string()
        .contains("positive signed integer attribute 1 exceeds i64"));

    let payload = packed_attr_payload(packed::packed::TYPECODE_SIGNEDINT_NEGATIVE, 1u64 << 63);
    let mut parser = PackedParser::new(&payload);
    let root = parser
        .parse_root()
        .expect("negative signed i64::MIN magnitude should decode");
    assert_eq!(root.attr_signed(1), Some(i64::MIN));
}

#[test]
fn packed_parser_does_not_wrap_narrow_attribute_values() {
    let packed = include_str!("packed.rs");
    for forbidden in [
        "self.read_integer(len)? as i64",
        "-(self.read_integer(len)? as i64)",
        "self.read_integer(len)? as usize",
        "self.offset + str_len",
        "i64::try_from(*value).ok()",
    ] {
        assert!(
            !packed.contains(forbidden),
            "packed parser must fail closed instead of wrapping attribute values: {forbidden}"
        );
    }
}

#[test]
fn packed_attr_signed_does_not_treat_oversized_unsigned_as_signed() {
    let mut root = PackedElement {
        id: 0,
        attrs: PackedAttrs::new(),
        children: Vec::new(),
    };
    root.attrs
        .insert(1, PackedAttrValue::Unsigned(i64::MAX as u64));
    root.attrs
        .insert(2, PackedAttrValue::Unsigned(i64::MAX as u64 + 1));

    assert_eq!(root.attr_signed(1), Some(i64::MAX));
    assert_eq!(root.attr_signed(2), None);
}

#[test]
fn decodes_real_x86_64_sla_construct_templates() {
    let path = packaged_sla_path("x86", "x86-64.sla");
    let library = load_construct_templates_from_sla(path).expect("decode x86-64.sla");
    assert!(!library.source_files.is_empty());
    assert!(!library.spaces.is_empty());
    assert!(!library.constructors_by_source.is_empty());
    assert!(!library.native.subtables.is_empty());
    let instruction = library
        .native
        .subtables
        .get("instruction")
        .expect("native instruction subtable");
    assert!(
        instruction.decision_tree.is_some(),
        "native instruction subtable must preserve decision root"
    );
    assert!(
        instruction
            .constructors
            .iter()
            .any(|ctor| !ctor.construct_tpl.ops.is_empty() || ctor.construct_tpl.result.is_some()),
        "native constructors must preserve decoded ConstructTpl payloads"
    );
}

#[test]
fn sla_unimpl_constructors_decode_as_empty_runtime_ready_templates() {
    let path = packaged_sla_path("AARCH64", "AARCH64.sla");
    let library = load_construct_templates_from_sla(path).expect("decode AARCH64.sla");
    let instruction = library
        .native
        .subtables
        .get("instruction")
        .expect("native instruction subtable");

    let unimplemented = [
        ("AARCH64instructions.sinc", 3997),
        ("AARCH64instructions.sinc", 4001),
        ("AARCH64instructions.sinc", 4005),
        ("AARCH64sve.sinc", 5582),
    ];
    for (source_file, line) in unimplemented {
        let constructor = instruction
            .constructors
            .iter()
            .find(|constructor| {
                constructor.debug_source_file.ends_with(source_file)
                    && constructor.debug_source_line == line
            })
            .unwrap_or_else(|| panic!("missing unimpl constructor at {source_file}:{line}"));
        assert_eq!(constructor.decode_status, CompiledSlaDecodeStatus::Decoded);
        assert!(constructor.construct_tpl.result.is_none());
        assert!(constructor.construct_tpl.ops.is_empty());
    }
}

#[test]
fn sla_template_decoder_does_not_synthesize_unknown_subtables() {
    let templates = include_str!("templates.rs");
    assert!(
        !templates.contains("unknown_subtable_"),
        "compiled .sla subtable decoding must fail closed instead of synthesizing subtable names"
    );
}

#[test]
fn sla_decision_decode_does_not_synthesize_always_true_patterns() {
    let templates = include_str!("templates.rs");
    assert!(
        !templates.contains("always_true_instruction_pattern"),
        "compiled .sla decision decode must fail closed instead of synthesizing match-all leaf patterns"
    );
    assert!(
        !templates.contains("decode_decision_tree(id, child).ok()"),
        "compiled .sla decision decode errors must not be silently dropped"
    );
}

#[test]
fn sla_decision_node_shape_fields_are_not_synthesized() {
    let templates = include_str!("templates.rs");
    for forbidden in [
        "element.attr_bool(sla_format::ATTR_CONTEXT)",
        "element.attr_int(sla_format::ATTR_STARTBIT)",
        "element.attr_int(sla_format::ATTR_SIZE)",
    ] {
        assert!(
            !templates.contains(forbidden),
            "decision node decode must fail closed instead of synthesizing shape fields: {forbidden}"
        );
    }
}

#[test]
fn sla_decision_pair_constructor_id_is_required() {
    let templates = include_str!("templates.rs");
    for forbidden in [
        "child.attr_unsigned(sla_format::ATTR_ID).or_else",
        "then(|| pair_child.attr_unsigned(sla_format::ATTR_ID))",
        "let Some(constructor_id) = constructor_id else",
    ] {
        assert!(
            !templates.contains(forbidden),
            "decision pair decode must read ATTR_ID directly instead of falling back or skipping: {forbidden}"
        );
    }
}

#[test]
fn sla_named_section_decode_errors_are_not_dropped() {
    let templates = include_str!("templates.rs");
    assert!(
        !templates.contains("decode named section")
            || templates.contains("decode_named_construct_tpl"),
        "named ConstructTpl decode failures must be surfaced, not only traced"
    );
}

#[test]
fn sla_symbol_pattern_expression_decode_errors_are_not_dropped() {
    let symbols = include_str!("symbols.rs");
    let display = include_str!("display.rs");
    for (name, source) in [("symbols.rs", symbols), ("display.rs", display)] {
        assert!(
            !source.contains("decode_pattern_expression(child).ok()"),
            "{name} must not silently drop malformed SLA pattern expressions"
        );
    }
}

#[test]
fn sla_operand_subsymbol_refs_are_not_downgraded_to_generic() {
    let symbols = include_str!("symbols.rs");
    assert!(
        symbols.contains("references unknown subsym")
            && !symbols.contains(".and_then(|value| display_symbols.get(&(value as u32)))"),
        "operand subsym references must fail closed instead of becoming generic operands"
    );
}

#[test]
fn sla_operand_symbol_shape_fields_are_not_synthesized() {
    let symbols = include_str!("symbols.rs");
    let packed = include_str!("packed.rs");
    let native = include_str!("native.rs");
    for forbidden in [
        "pub fn attr_int",
        "pub fn attr_bool(&self",
        "attr_signed(id).unwrap_or(0)",
        "attr_bool_value(id).unwrap_or(false)",
    ] {
        assert!(
            !packed.contains(forbidden),
            "packed SLA attribute access must expose optional values instead of synthesized defaults: {forbidden}"
        );
    }
    assert!(
        !native.contains("unwrap_or(u32::MAX)"),
        "native SLA model must preserve subtable ids instead of synthesizing sentinel ids"
    );
    for forbidden in [
        ".attr_signed(sla_format::ATTR_OFF).unwrap_or(0)",
        ".attr_signed(sla_format::ATTR_BASE).unwrap_or(-1)",
        ".attr_unsigned(sla_format::ATTR_MINLEN).unwrap_or(0)",
    ] {
        assert!(
            !symbols.contains(forbidden),
            "operand symbol decode must fail closed instead of synthesizing shape fields: {forbidden}"
        );
    }
}

#[test]
fn sla_symbol_narrow_integer_fields_fail_closed() {
    let mut tokenfield = PackedElement {
        id: sla_format::ELEM_TOKENFIELD,
        attrs: PackedAttrs::new(),
        children: Vec::new(),
    };
    tokenfield
        .attrs
        .insert(sla_format::ATTR_BIGENDIAN, PackedAttrValue::Bool(false));
    tokenfield
        .attrs
        .insert(sla_format::ATTR_SIGNBIT, PackedAttrValue::Bool(false));
    tokenfield
        .attrs
        .insert(sla_format::ATTR_STARTBIT, PackedAttrValue::Signed(-1));
    tokenfield
        .attrs
        .insert(sla_format::ATTR_ENDBIT, PackedAttrValue::Signed(0));
    tokenfield
        .attrs
        .insert(sla_format::ATTR_STARTBYTE, PackedAttrValue::Signed(0));
    tokenfield
        .attrs
        .insert(sla_format::ATTR_ENDBYTE, PackedAttrValue::Signed(0));
    tokenfield
        .attrs
        .insert(sla_format::ATTR_SHIFT, PackedAttrValue::Signed(0));

    let err = decode_token_field(&tokenfield).expect_err("negative bit index must fail");
    assert!(err
        .to_string()
        .contains("tokenfield startbit out of u32 range"));

    let mut operand_exp = PackedElement {
        id: sla_format::ELEM_OPERAND_EXP,
        attrs: PackedAttrs::new(),
        children: Vec::new(),
    };
    operand_exp
        .attrs
        .insert(sla_format::ATTR_INDEX, PackedAttrValue::Signed(-1));
    let err =
        decode_pattern_expression(&operand_exp).expect_err("negative operand index must fail");
    assert!(err
        .to_string()
        .contains("operand_exp index out of usize range"));
}

#[test]
fn sla_symbol_decode_does_not_wrap_narrow_integer_fields() {
    let symbols = include_str!("symbols.rs");
    for forbidden in [
        "attr_unsigned(sla_format::ATTR_WORDSIZE)\n            .map(|v| v as u32)",
        "ok_or_else(|| anyhow!(\"operand_sym missing id\"))? as u32",
        "ok_or_else(|| anyhow!(\"operand_sym missing index\"))? as usize",
        "ok_or_else(|| anyhow!(\"tokenfield missing startbit\"))? as u32",
        "ok_or_else(|| anyhow!(\"context_op missing word index\"))? as u32",
        "ok_or_else(|| anyhow!(\"operand_exp missing index\"))? as usize",
        "ok_or_else(|| anyhow!(\"contextfield missing startbit\"))? as u32",
    ] {
        assert!(
            !symbols.contains(forbidden),
            "SLA symbol decode must fail closed instead of wrapping narrow fields: {forbidden}"
        );
    }
}

#[test]
fn sla_space_shape_fields_are_not_synthesized() {
    let symbols = include_str!("symbols.rs");
    for forbidden in [
        ".attr_unsigned(sla_format::ATTR_SIZE)\n            .map(|v| v as u32)\n            .unwrap_or(0)",
        "space.attr_string(sla_format::ATTR_NAME).unwrap_or(\"unique\")",
    ] {
        assert!(
            !symbols.contains(forbidden),
            "space decode must fail closed instead of synthesizing shape fields: {forbidden}"
        );
    }
}

#[test]
fn sla_display_symbol_decode_does_not_synthesize_defaults() {
    let display = include_str!("display.rs");
    for forbidden in [
        "unwrap_or_default()",
        "let Some(space_index)",
        "let Some(name)",
        "let Some(space)",
        "filter_map(|child| child.attr_unsigned",
        "filter_map(|var_id| fixed_varnodes",
    ] {
        assert!(
            !display.contains(forbidden),
            "display symbol decode must fail closed instead of skipping/defaulting: {forbidden}"
        );
    }
    assert!(
        display.contains("fn decoded_name_table_entry"),
        "empty name table entries must be represented explicitly, not through broad defaulting"
    );
}

#[test]
fn sla_display_symbol_narrow_integer_fields_fail_closed() {
    let mut spaces = BTreeMap::new();
    spaces.insert(
        1,
        CompiledSpaceRef {
            name: "register".into(),
            index: 1,
            word_size: 1,
            addr_size: 8,
        },
    );
    let mut symbol_names = BTreeMap::new();
    symbol_names.insert(7, "r0".to_string());
    let subtable_names = BTreeMap::new();

    let mut root = PackedElement {
        id: sla_format::ELEM_SLEIGH,
        attrs: PackedAttrs::new(),
        children: Vec::new(),
    };
    let mut varnode = PackedElement {
        id: sla_format::ELEM_VARNODE_SYM,
        attrs: PackedAttrs::new(),
        children: Vec::new(),
    };
    varnode
        .attrs
        .insert(sla_format::ATTR_ID, PackedAttrValue::Unsigned(7));
    varnode
        .attrs
        .insert(sla_format::ATTR_SPACE, PackedAttrValue::Unsigned(1));
    varnode
        .attrs
        .insert(sla_format::ATTR_OFF, PackedAttrValue::Unsigned(0));
    varnode
        .attrs
        .insert(sla_format::ATTR_SIZE, PackedAttrValue::Signed(-1));
    root.children.push(varnode);

    let err = decode_display_symbols(
        &PackedTree::new(&root),
        &spaces,
        &symbol_names,
        &subtable_names,
    )
    .expect_err("negative fixed varnode size must fail");
    assert!(err
        .to_string()
        .contains("varnode_sym size out of u32 range"));
}

#[test]
fn sla_display_symbol_decode_does_not_wrap_narrow_integer_fields() {
    let display = include_str!("display.rs");
    for forbidden in [
        ".map(|value| value as u32)",
        "size.max(0) as u32",
        "as u32;",
    ] {
        assert!(
            !display.contains(forbidden),
            "display symbol decode must fail closed instead of wrapping narrow fields: {forbidden}"
        );
    }
}

#[test]
fn sla_construct_tpl_label_count_is_not_clamped() {
    let templates = include_str!("templates.rs");
    assert!(
        !templates.contains(".unwrap_or_default()\n        .max(0)"),
        "construct_tpl labels must preserve Ghidra's explicit signed field semantics and fail on malformed negative values"
    );
    assert!(
        templates.contains("construct_tpl has negative label count"),
        "construct_tpl decode must fail closed on negative label counts"
    );
}

#[test]
fn sla_template_decode_does_not_wrap_narrow_integer_fields() {
    let templates = include_str!("templates.rs");
    for forbidden in [
        "symbol_names.insert(id as u32",
        "let id = local_index as u32",
        "let section_idx = section_idx as usize",
        "child.attr_unsigned(sla_format::ATTR_ID).map(|id| id as u32)",
        "as u32;",
        "as usize;",
        "as i32;",
        "opcode_code as u32",
    ] {
        assert!(
            !templates.contains(forbidden),
            "SLA template decode must fail closed instead of wrapping narrow fields: {forbidden}"
        );
    }
}

#[test]
fn sla_constructor_decode_errors_are_not_broadly_downgraded_to_unsupported_templates() {
    let templates = include_str!("templates.rs");
    assert!(
        !templates.contains("parse_constructor(id, &name, child, slot).unwrap_or_else"),
        "constructor decode failures must not be broadly downgraded through unwrap_or_else"
    );
    assert!(
        !templates.contains("reason == \"missing_construct_tpl\"")
            && templates.contains("Err(reason) => return Err(anyhow!(reason))"),
        "constructors without p-code bodies must decode as empty templates; malformed constructors must still fail closed"
    );
}

#[test]
fn sla_context_commit_decode_does_not_synthesize_zero_fields() {
    let templates = include_str!("templates.rs");
    for forbidden in [
        ".attr_unsigned(sla_format::ATTR_ID)\n                    .map(|v| v as u32)\n                    .unwrap_or(0)",
        ".attr_unsigned(sla_format::ATTR_NUMBER)\n                    .map(|v| v as u32)\n                    .unwrap_or(0)",
        ".attr_unsigned(sla_format::ATTR_MASK)\n                    .map(|v| v as u32)\n                    .unwrap_or(0)",
        ".map(|sym| sym.hand_index as u32)\n                    .unwrap_or(u32::MAX)",
    ] {
        assert!(
            !templates.contains(forbidden),
            "context commit decode must fail closed instead of synthesizing fields or targets"
        );
    }
    assert!(
        templates.contains("CompiledContextCommitTarget::OperandHandle")
            && templates.contains("Some(\"inst_next\") => CompiledContextCommitTarget::InstNext")
            && templates.contains("context_commit_unknown_target_symbol"),
        "context commit target must be decoded as a checked TripleSymbol target"
    );
}

#[test]
fn sla_offset_plus_requires_encoded_plus() {
    let templates = include_str!("templates.rs");
    assert!(
        templates.contains("const_handle offset_plus missing plus")
            && templates.contains("const_handle non-offset_plus has unexpected plus"),
        "ConstTpl v_offset_plus must preserve Ghidra ATTR_PLUS shape instead of defaulting"
    );
}

#[test]
fn sla_pattern_block_decode_does_not_synthesize_zero_shape_fields() {
    let templates = include_str!("templates.rs");
    for forbidden in [
        ".attr_signed(sla_format::ATTR_OFF)\n        .unwrap_or_default()",
        ".attr_signed(sla_format::ATTR_NONZERO)\n        .unwrap_or_default()",
    ] {
        assert!(
            !templates.contains(forbidden),
            "pattern block decode must fail closed instead of synthesizing shape fields: {forbidden}"
        );
    }
}

#[test]
fn sla_constructor_identity_fields_are_not_synthesized() {
    let templates = include_str!("templates.rs");
    for forbidden in [
        "constructor\n                .attr_unsigned(sla_format::ATTR_PARENT)\n                .unwrap_or",
        "constructor\n                .attr_signed(sla_format::ATTR_FIRST)\n                .unwrap_or",
        ".attr_unsigned(sla_format::ATTR_LINE)\n                .unwrap_or(0)",
        ".attr_unsigned(sla_format::ATTR_LENGTH)\n                .unwrap_or(0)",
        "let source_index = constructor.attr_unsigned(sla_format::ATTR_SOURCE);",
    ] {
        assert!(
            !templates.contains(forbidden),
            "constructor decode must use required signed SLA fields, not synthesized defaults: {forbidden}"
        );
    }
}

#[test]
fn sla_constructor_first_whitespace_comes_from_sla_payload() {
    let templates = include_str!("templates.rs");
    assert!(
        !templates.contains("display_pieces.iter().position"),
        "constructor first whitespace must come from ATTR_FIRST, not reconstructed display text"
    );
    assert!(
        templates.contains("sla_format::ATTR_FIRST"),
        "constructor decode must read Ghidra's encoded first whitespace attribute"
    );
}

#[test]
fn sla_constructor_operand_lengths_are_not_synthesized() {
    let templates = include_str!("templates.rs");
    assert!(
        !templates.contains("operand_minimum_lengths_by_index.remove(&slot).unwrap_or(0)"),
        "constructor operand length decode must fail closed instead of synthesizing zero length"
    );
}

#[test]
fn sla_constructor_display_operands_are_not_synthesized() {
    let templates = include_str!("templates.rs");
    let native = include_str!("native.rs");
    for forbidden in [
        "display_operands_by_index.remove(&slot).unwrap_or",
        "display: template.display_operands.get(index).cloned().unwrap_or",
    ] {
        assert!(
            !templates.contains(forbidden) && !native.contains(forbidden),
            "constructor display operands must be decoded metadata, not synthesized Generic fallbacks: {forbidden}"
        );
    }
}

#[test]
fn sla_constructor_display_pieces_are_not_silently_dropped() {
    let templates = include_str!("templates.rs");
    for forbidden in [
        "if let Some(index) =\n                            child.attr_signed(sla_format::ATTR_ID).map(|x| x as usize)",
        "if let Some(piece) = child.attr_string(sla_format::ATTR_PIECE)",
    ] {
        assert!(
            !templates.contains(forbidden),
            "constructor display decode must fail closed instead of dropping malformed display pieces: {forbidden}"
        );
    }
}

#[test]
fn sla_root_unique_base_is_not_synthesized() {
    let templates = include_str!("templates.rs");
    assert!(
        !templates.contains("root.attr_unsigned(sla_format::ATTR_UNIQBASE).unwrap_or(0)"),
        "compiled .sla root decode must fail closed instead of synthesizing uniqbase"
    );
}

#[test]
fn sla_root_unique_mask_default_matches_ghidra() {
    let templates = include_str!("templates.rs");
    assert!(
        templates.contains("unwrap_or_else(ghidra_absent_uniqmask_default)"),
        "compiled .sla root decode must name Ghidra's absent uniqmask default"
    );
    assert!(
        templates.contains("fn ghidra_absent_uniqmask_default() -> u64 {\n    0\n}"),
        "compiled .sla root decode must use Ghidra's absent uniqmask default of 0"
    );
    assert!(
        !templates.contains(".attr_unsigned(sla_format::ATTR_UNIQMASK)\n        .unwrap_or(u64::MAX)"),
        "compiled .sla root decode must not synthesize all address bits as the unique allocation mask"
    );
}

#[test]
fn sla_constructor_identity_is_not_silently_overwritten() {
    let templates = include_str!("templates.rs");
    let forbidden = "constructors_by_index.insert(slot, template);";
    assert!(
        !templates.contains(forbidden),
        "compiled .sla constructor identity must fail closed instead of overwriting duplicate slots: {forbidden}"
    );
}

#[test]
fn sla_constructor_slots_follow_ghidra_subtable_ordinals() {
    let templates = include_str!("templates.rs");
    for forbidden in [
        ".attr_unsigned(sla_format::ATTR_ID)\n                .map(|value|",
        ".transpose()?\n                .unwrap_or(local_index)",
        ".unwrap_or(local_index)",
        "missing packed id",
    ] {
        assert!(
            !templates.contains(forbidden),
            "compiled .sla constructor identity must use Ghidra subtable ordinals instead of ATTR_ID fallback/rewrite: {forbidden}"
        );
    }
    assert!(
        templates.contains("let slot = local_index;"),
        "compiled .sla constructor identity must make the Ghidra subtable ordinal contract explicit"
    );
}

#[test]
fn sla_constructor_source_index_conversion_is_not_silent() {
    let templates = include_str!("templates.rs");
    assert!(
        !templates.contains("u64::try_from(source_index).ok()"),
        "constructor source index conversion must only treat negative values as generated, not silently drop conversion errors"
    );
    assert!(
        templates.contains("optional_nonnegative_u64(source_index"),
        "constructor source index decode must use the explicit optional nonnegative conversion helper"
    );
}

#[test]
fn sla_decode_diagnostics_are_trace_gated() {
    let templates = include_str!("templates.rs");
    for forbidden in ["SLA Symbols Found", "'instruction' Root Node"] {
        assert!(
            !templates.contains(forbidden),
            "compiled .sla decode must not emit unconditional diagnostics: {forbidden}"
        );
    }
}

#[test]
fn decodes_x86_varnode_list_selector_expressions() {
    let path = packaged_sla_path("x86", "x86-64.sla");
    let library = load_construct_templates_from_sla(path).expect("decode x86-64.sla");
    let constructors = library
        .constructors_by_source
        .get("avx.sinc:6")
        .expect("AVX constructor using a varnode-list selector expression");
    assert!(
        constructors.iter().any(
            |ctor| ctor.decode_status == CompiledSlaDecodeStatus::Decoded
                && ctor.operand_specs.iter().any(|spec| matches!(
                    spec,
                    CompiledOperandSpec::SlaVarnodeListExpression { .. }
                ))
        ),
        "avx.sinc:6 should decode through a spec-derived varnode-list selector expression"
    );
}

/// A varnode list keeps one entry per selector value, `None` for a `_` hole:
/// AArch64's `aa_Wss` attaches `[ w1 _ w3 _ .. w29 _ wzr _ ]` (#1391).
#[test]
fn aarch64_varnode_lists_keep_their_holes() {
    let path = packaged_sla_path("AARCH64", "AARCH64.sla");
    let library = load_construct_templates_from_sla(path).expect("decode AARCH64.sla");
    let second_of_pair = library
        .subtables
        .values()
        .flat_map(|table| &table.constructors)
        .flat_map(|ctor| &ctor.operand_specs)
        .find_map(|spec| match spec {
            CompiledOperandSpec::SlaVarnodeList { entries, .. }
                if matches!(entries.first(), Some(Some(first)) if first.name.as_ref() == "w1") =>
            {
                Some(entries)
            }
            _ => None,
        })
        .expect("the aa_Wss/aa_Wtt varnode list");
    assert_eq!(second_of_pair.len(), 32);
    for (index, entry) in second_of_pair.iter().enumerate() {
        let expected = match index {
            30 => Some("wzr".to_string()),
            odd if odd % 2 == 1 => None,
            even => Some(format!("w{}", even + 1)),
        };
        assert_eq!(
            entry.as_ref().map(|entry| entry.name.to_string()),
            expected,
            "selector {index}"
        );
    }
}

#[test]
fn decodes_real_aarch64_rm_gpr64_subtable_without_placeholders() {
    let path = packaged_sla_path("AARCH64", "AARCH64.sla");
    let library = load_construct_templates_from_sla(path).expect("decode AARCH64.sla");
    let subtable = library
        .subtables
        .get("Rm_GPR64")
        .expect("Rm_GPR64 subtable");
    assert!(
        !subtable.constructors.is_empty(),
        "Rm_GPR64 must contain constructors"
    );
    assert!(
        subtable
            .constructors
            .iter()
            .all(|ctor| !ctor.source_key.starts_with("sla_decode_failed_constructor")),
        "Rm_GPR64 subtable should decode concrete constructors, got {:?}",
        subtable
            .constructors
            .iter()
            .map(|ctor| (&ctor.id, &ctor.source_key, &ctor.display_template.display))
            .collect::<Vec<_>>()
    );
    let native_subtable = library
        .native
        .subtables
        .get("Rm_GPR64")
        .expect("native Rm_GPR64 subtable");
    assert_eq!(
        native_subtable.constructors.len(),
        subtable.constructors.len()
    );
    assert!(
        native_subtable
            .constructors
            .iter()
            .all(|ctor| ctor.subtable_name == "Rm_GPR64"),
        "native constructors must carry subtable identity"
    );
}

#[test]
fn native_decision_terminal_pairs_use_sla_constructor_identity() {
    let path = packaged_sla_path("x86", "x86-64.sla");
    let library = load_construct_templates_from_sla(path).expect("decode x86-64.sla");
    let instruction = library
        .native
        .subtables
        .get("instruction")
        .expect("native instruction subtable");
    let tree = instruction
        .decision_tree
        .as_ref()
        .expect("native instruction decision tree");
    let terminal_pairs = tree
        .nodes
        .iter()
        .flat_map(|node| &node.terminal_pairs)
        .collect::<Vec<_>>();
    assert!(
        !terminal_pairs.is_empty(),
        "native decision tree must preserve terminal constructor pairs"
    );
    assert!(
        terminal_pairs
            .iter()
            .all(|pair| pair.subtable_id == instruction.id),
        "terminal pairs must be keyed by .sla subtable identity"
    );
    assert!(
        terminal_pairs.iter().any(|pair| {
            instruction
                .constructors
                .iter()
                .any(|ctor| ctor.constructor_id == pair.constructor_id)
        }),
        "terminal constructor ids must resolve within the same native subtable"
    );
}

#[test]
fn debug_aarch64_rm_gpr64_constructor_shape() {
    let path = packaged_sla_path("AARCH64", "AARCH64.sla");
    let artifact = load_compiled_sla(&path).expect("load AARCH64.sla");
    let mut parser = PackedParser::new(&artifact.payload);
    let root = parser.parse_root().expect("parse root");
    let mut symbol_names = BTreeMap::new();
    if let Some(sym_tab) = root
        .descendants_with_id(sla_format::ELEM_SYMBOL_TABLE)
        .into_iter()
        .next()
    {
        for head in &sym_tab.children {
            if let Some(id) = head.attr_unsigned(sla_format::ATTR_ID) {
                if let Some(name) = head.attr_string(sla_format::ATTR_NAME) {
                    symbol_names.insert(id as u32, name.to_string());
                }
            }
        }
    }
    let rm = root
        .descendants_with_id(sla_format::ELEM_SUBTABLE_SYM)
        .into_iter()
        .find(|sub| {
            sub.attr_unsigned(sla_format::ATTR_ID)
                .map(|id| {
                    symbol_names
                        .get(&(id as u32))
                        .map(|n| n == "Rm_GPR64")
                        .unwrap_or(false)
                })
                .unwrap_or(false)
                || sub.attr_string(sla_format::ATTR_NAME) == Some("Rm_GPR64")
        })
        .expect("Rm_GPR64 subtable");
    for (idx, ctor) in rm
        .children
        .iter()
        .filter(|child| child.id == sla_format::ELEM_CONSTRUCTOR)
        .enumerate()
    {
        eprintln!("CTOR {idx} attrs={:?}", ctor.attrs);
        for child in &ctor.children {
            eprintln!("  child id={} attrs={:?}", child.id, child.attrs);
        }
    }
}

#[test]
fn debug_aarch64_rm_gpr64_operand_symbol_shape() {
    let path = packaged_sla_path("AARCH64", "AARCH64.sla");
    let artifact = load_compiled_sla(&path).expect("load AARCH64.sla");
    let mut parser = PackedParser::new(&artifact.payload);
    let root = parser.parse_root().expect("parse root");
    for operand in root.descendants_with_id(sla_format::ELEM_OPERAND_SYM) {
        let id = operand
            .attr_unsigned(sla_format::ATTR_ID)
            .unwrap_or(u64::MAX);
        if matches!(id, 1227 | 1228 | 1254 | 1255) {
            eprintln!("OPERAND_SYM id={id} attrs={:?}", operand.attrs);
            for child in &operand.children {
                eprintln!("  child id={} attrs={:?}", child.id, child.attrs);
                for grand in &child.children {
                    eprintln!("    grandchild id={} attrs={:?}", grand.id, grand.attrs);
                }
            }
        }
    }
    for head in root.descendants_with_id(sla_format::ELEM_VARNODE_SYM_HEAD) {
        let id = head.attr_unsigned(sla_format::ATTR_ID).unwrap_or(u64::MAX);
        if matches!(id, 1227 | 1228 | 1254 | 1255) {
            eprintln!("VARNODE_HEAD id={id} attrs={:?}", head.attrs);
            for child in &head.children {
                eprintln!("  child id={} attrs={:?}", child.id, child.attrs);
                for grand in &child.children {
                    eprintln!("    grandchild id={} attrs={:?}", grand.id, grand.attrs);
                }
            }
        }
    }
    for head in root.descendants_with_id(sla_format::ELEM_NAME_SYM) {
        let id = head.attr_unsigned(sla_format::ATTR_ID).unwrap_or(u64::MAX);
        if matches!(id, 1227 | 1228 | 1254 | 1255) {
            eprintln!("NAME_SYM id={id} attrs={:?}", head.attrs);
            for child in &head.children {
                eprintln!("  child id={} attrs={:?}", child.id, child.attrs);
            }
        }
    }
    for head in root.descendants_with_id(sla_format::ELEM_VARLIST_SYM) {
        let id = head.attr_unsigned(sla_format::ATTR_ID).unwrap_or(u64::MAX);
        if matches!(id, 1227 | 1228 | 1254 | 1255) {
            eprintln!("VARLIST_SYM id={id} attrs={:?}", head.attrs);
            for child in &head.children {
                eprintln!("  child id={} attrs={:?}", child.id, child.attrs);
            }
        }
    }
}

#[test]
fn x86_64_sla_userops_include_syscall() {
    use crate::compiler::sla::load_construct_templates_from_sla;
    use std::path::PathBuf;
    let path = packaged_sla_path("x86", "x86-64.sla");
    let lib = load_construct_templates_from_sla(&path).expect("load x86-64.sla");
    assert!(
        !lib.userops.is_empty(),
        "expected USEROP_HEAD entries in x86-64.sla"
    );
    let has_syscall = lib.userops.values().any(|n| n == "syscall");
    assert!(
        has_syscall,
        "expected syscall userop, got first entries: {:?}",
        lib.userops.iter().take(12).collect::<Vec<_>>()
    );
    // CallOther const ids are dense (syscall is early, typically index 5 on x86).
    let max_id = lib.userops.keys().copied().max().unwrap_or(0);
    assert!(
        max_id < 10_000,
        "userop indices look like symbol IDs (max={max_id}), not dense CallOther indices"
    );
    // Sanity: index 5 is "syscall" in current Ghidra x86-64.sla / ia.sinc order.
    if let Some(name) = lib.userops.get(&5) {
        assert_eq!(name, "syscall", "unexpected userop 5: {name}");
    }
}

#[test]
fn runtime_maps_decode_matches_full_template_decode() {
    use crate::compiler::sla::{
        load_construct_templates_from_sla, load_runtime_maps_from_sla_bytes,
    };
    let path = packaged_sla_path("x86", "x86-64.sla");
    let bytes = std::fs::read(&path).expect("read x86-64.sla");
    let full = load_construct_templates_from_sla(&path).expect("full decode x86-64.sla");
    let light = load_runtime_maps_from_sla_bytes(&path, &bytes).expect("light decode x86-64.sla");
    assert_eq!(light.register_map, full.register_map);
    assert_eq!(light.userops, full.userops);
}

/// The `.sla` must carry every context field the runtime looks up by name.
///
/// This is the fact the "load from .sla instead of compiling" question turns
/// on. It is deliberately *not* a set-equality check against the compiled
/// frontend: that list is wider because `parse_define_bit_ranges` also picks up
/// the varlist symbols `attach variables` derives from a context field
/// (`vexVVVV_XmmReg`, `evexV5_ZmmReg`, ... on x86-64 -- 10 of its 53 entries).
/// Those are not context fields, no `.pspec` names one, and the `.sla` is right
/// to list only the 43 real ones. What has to hold is that the names with a
/// consumer are all present.
#[test]
fn sla_carries_the_context_fields_the_runtime_resolves_by_name() {
    use crate::compiler::packaged_sla_for_entry_spec;

    // `address_state::LOW_BIT_CODE_CONTEXT_FIELDS`, the only names the runtime
    // resolves textually.
    const WANTED: [&str; 4] = ["TMode", "T", "ISA_MODE", "LowBitCodeMode"];

    let specs = crate::compiler::discover_all_entry_specs()
        .expect("entry specs from the committed spec tree");

    let mut checked = 0usize;
    for entry in specs.iter().filter(|e| e.entry_id.starts_with("ARM")) {
        let Ok(Some(sla_path)) = packaged_sla_for_entry_spec(&entry.path) else {
            continue;
        };
        let Ok(library) = super::load_construct_templates_from_sla(&sla_path) else {
            continue;
        };
        let names: std::collections::BTreeSet<&str> = library
            .native
            .context_fields
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        // A base ARMv4 has no Thumb and so no TMode; the assertion is that a
        // language carrying any of these carries all of them, not that every
        // ARM variant has them.
        let present: Vec<&str> = WANTED
            .iter()
            .copied()
            .filter(|w| names.contains(w))
            .collect();
        if present.is_empty() {
            continue;
        }
        assert_eq!(
            present.len(),
            WANTED.len(),
            "{}: .sla has only {present:?} of {WANTED:?}",
            entry.entry_id
        );
        checked += 1;
    }
    assert!(
        checked >= 8,
        "expected several Thumb-capable ARM languages, checked {checked}"
    );
}

/// Shards of [`sla_context_field_names_shard`]. Each entry's `.sla` is
/// compiled on first use; on a cold cache one test compiling all 381 of them
/// took 86 s of nextest's 120 s on a CI runner, so the walk is split.
const CONTEXT_NAME_SHARDS: usize = 4;

/// Names come from the symbol-table *header* pass, which nothing read before.
/// Checks every `shard`-th entry; returns how many context fields it saw.
fn sla_context_field_names_shard(shard: usize) -> usize {
    use crate::compiler::packaged_sla_for_entry_spec;

    let specs = crate::compiler::discover_all_entry_specs()
        .expect("entry specs from the committed spec tree");
    let mut with_fields = 0usize;
    for entry in specs
        .iter()
        .enumerate()
        .filter(|(i, _)| i % CONTEXT_NAME_SHARDS == shard)
        .map(|(_, entry)| entry)
    {
        let Ok(Some(sla_path)) = packaged_sla_for_entry_spec(&entry.path) else {
            continue;
        };
        let Ok(library) = super::load_construct_templates_from_sla(&sla_path) else {
            continue;
        };
        for field in &library.native.context_fields {
            assert!(
                !field.name.is_empty(),
                "{}: context symbol {} decoded with an empty name",
                entry.entry_id,
                field.symbol_id
            );
            with_fields += 1;
        }
    }
    // The unsharded test required more than 500 in the whole corpus. Shards
    // run as separate processes and cannot add their counts up, so each must
    // reach its share of that floor: four shards over 125 is over 500.
    const CORPUS_FLOOR: usize = 500;
    assert!(
        with_fields > CORPUS_FLOOR / CONTEXT_NAME_SHARDS,
        "shard {shard} saw {with_fields} context fields, under its share of {CORPUS_FLOOR}"
    );
    with_fields
}

#[test]
fn sla_context_field_names_are_never_empty_0() {
    sla_context_field_names_shard(0);
}
#[test]
fn sla_context_field_names_are_never_empty_1() {
    sla_context_field_names_shard(1);
}
#[test]
fn sla_context_field_names_are_never_empty_2() {
    sla_context_field_names_shard(2);
}
#[test]
fn sla_context_field_names_are_never_empty_3() {
    sla_context_field_names_shard(3);
}

/// The bit ranges decoded from the `.sla` must equal the ones the `.slaspec`
/// compiler derives, for every context field that has a consumer.
///
/// `infer_default_context_from_pspec` maps `<set name=... val=...>` onto bits
/// using exactly this table, so a disagreement here is a wrong initial context
/// -- which on ARM decides Thumb vs ARM decoding and would be silent.
#[test]
fn sla_context_bit_ranges_match_the_compiled_frontend() {
    use crate::compiler::{compile_frontend_for_entry_spec, packaged_sla_for_entry_spec};

    let specs = crate::compiler::discover_all_entry_specs()
        .expect("entry specs from the committed spec tree");

    let mut compared = 0usize;
    let mut fields_checked = 0usize;
    for entry_id in ["x86-64", "ARM8_le", "ARM7_le", "8051", "mips32R6le"] {
        let Some(entry) = specs.iter().find(|e| e.entry_id == entry_id) else {
            continue;
        };
        let Ok(Some(sla_path)) = packaged_sla_for_entry_spec(&entry.path) else {
            continue;
        };
        let Ok(library) = super::load_construct_templates_from_sla(&sla_path) else {
            continue;
        };
        let Ok(compiled) = compile_frontend_for_entry_spec(&entry.path) else {
            continue;
        };

        let spec_ranges: std::collections::BTreeMap<&str, (u32, u32)> = compiled
            .language_layout
            .context_fields
            .iter()
            .map(|f| (f.name.as_str(), (f.bit_offset, f.bit_width)))
            .collect();

        for field in &library.native.context_fields {
            let Some(sla_range) = field.bit_range() else {
                continue;
            };
            let Some(spec_range) = spec_ranges.get(field.name.as_str()) else {
                // Present in the .sla but not the spec list: nothing consumes
                // it, so there is nothing to disagree about.
                continue;
            };
            assert_eq!(
                sla_range, *spec_range,
                "{entry_id}: context field {} bit range differs (.sla vs compiled spec)",
                field.name
            );
            fields_checked += 1;
        }
        compared += 1;
    }
    assert!(compared > 0, "expected at least one language to compare");
    assert!(
        fields_checked > 20,
        "expected many fields compared, got {fields_checked}"
    );
}

#[test]
fn packed_tree_answers_like_a_walk_of_the_root() {
    let element = |id, children| PackedElement {
        id,
        attrs: PackedAttrs::new(),
        children,
    };
    let mut marked = element(1, vec![element(2, vec![])]);
    marked.attrs.insert(7, packed::PackedAttrValue::Unsigned(1));
    marked.attrs.insert(7, packed::PackedAttrValue::Unsigned(2));
    assert_eq!(marked.attr_unsigned(7), Some(2), "the later value wins");
    let root = element(1, vec![marked, element(2, vec![element(1, vec![])])]);

    let tree = PackedTree::new(&root);
    for id in 0..4 {
        let addresses = |found: Vec<&PackedElement>| {
            found
                .into_iter()
                .map(std::ptr::from_ref)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            addresses(tree.descendants_with_id(id)),
            addresses(root.descendants_with_id(id)),
            "id {id}: same elements in the same order, the root excluded"
        );
    }
}

#[test]
fn parsing_without_an_id_drops_those_subtrees_and_keeps_the_rest() {
    let start = |id: u8| packed::packed::ELEMENT_START | id;
    let end = |id: u8| packed::packed::ELEMENT_END | id;
    // <1> <2> <3/> </2> <3/> </1>
    let bytes = [
        start(1),
        start(2),
        start(3),
        end(3),
        end(2),
        start(3),
        end(3),
        end(1),
    ];
    let ids = |root: &PackedElement| root.children().iter().map(|c| c.id).collect::<Vec<_>>();
    let whole = PackedParser::new(&bytes).parse_root().unwrap();
    assert_eq!(ids(&whole), [2, 3]);
    let without = PackedParser::new(&bytes).parse_root_without(2).unwrap();
    assert_eq!(ids(&without), [3]);

    // A skipped element is still checked.
    let mut broken = bytes;
    broken[3] = end(2);
    assert!(PackedParser::new(&broken).parse_root_without(2).is_err());
}

/// MIPS leaves context bits 28 and 29 unnamed in one place, so the `.sla`'s
/// packed layout puts `REL6` and `RELP` elsewhere than the source does. The
/// `.pspec` defaults must land on the `.sla`'s bits, or Release 6 decodes as
/// Release 2 (`balc` as `swc2`).
#[test]
fn mips_pspec_defaults_land_on_the_compiled_context_fields() {
    use crate::compiler::{
        compile_frontend_for_entry_spec, default_context_from_layout_and_pspec,
        discover_all_entry_specs, packaged_sla_for_entry_spec,
    };

    let specs = discover_all_entry_specs().expect("entry specs from the committed spec tree");
    // `mips32le` serves two `.pspec`s, so its languages take their defaults
    // through the variant path; `mips32R6le` has one of its own.
    for (entry_id, pspec, set) in [
        ("mips32R6le", "mips32R6.pspec", "REL6"),
        ("mips32le", "mips32.pspec", "RELP"),
    ] {
        let entry = specs
            .iter()
            .find(|e| e.entry_id == entry_id)
            .expect("MIPS entry");
        let compiled = compile_frontend_for_entry_spec(&entry.path).expect("MIPS frontend");
        let sla = packaged_sla_for_entry_spec(&entry.path)
            .expect("MIPS image")
            .expect("MIPS image");
        let library = super::load_construct_templates_from_sla(&sla).expect("MIPS library");
        // The `.sla`'s own position, not the frontend's: a frontend that kept
        // the source's would agree with itself.
        let (bit_offset, _) = library
            .native
            .context_fields
            .iter()
            .find(|f| f.name == set)
            .and_then(|f| f.bit_range())
            .expect("context field");
        let fields = &compiled.language_layout.context_fields;
        let pspec = entry.path.with_file_name(pspec);
        let context = default_context_from_layout_and_pspec(&entry.path, &pspec, fields)
            .expect("pspec defaults")
            .context();
        let word = context.word(bit_offset / 32).expect("word");
        assert_eq!(
            word >> (31 - bit_offset % 32) & 1,
            1,
            "{entry_id}: {set} at bit {bit_offset} is clear"
        );
        if entry_id == "mips32R6le" {
            assert_eq!(compiled.default_context, context);
        }
    }
}
