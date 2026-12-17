//! Runtime consumer for native TypeDB FPK kind 21 tables.
//!
//! Provides function prototype hints for FunctionDB-identified functions and
//! struct/union layout hints for aggregate field-name recovery.

use fission_core::resources::ResourceProvider;
use fission_knowledge::{FissionKnowledge, ResolvedLayout, TypeResolution};
use fission_loader::loader::LoadedBinary;
use fission_signatures::typedb::{TypeDatabase, TypeDbRecord, discover_type_databases};
use serde_json::Value;
use std::sync::LazyLock;

static TYPE_DATABASES: LazyLock<Vec<TypeDatabase>> = LazyLock::new(|| {
    let paths = ResourceProvider::global().paths().all_type_database_paths();
    let (databases, _errors) = discover_type_databases(&paths);
    databases
});

pub fn type_databases() -> &'static [TypeDatabase] {
    &TYPE_DATABASES
}

pub fn prototype_for_symbol(symbol: &str) -> Option<&'static TypeDbRecord> {
    type_databases()
        .iter()
        .find_map(|database| database.find_prototype(symbol))
}

pub fn aggregate_records() -> impl Iterator<Item = &'static TypeDbRecord> {
    type_databases()
        .iter()
        .flat_map(|database| database.records().iter())
        .filter(|record| matches!(record.kind.as_str(), "struct" | "union"))
}

pub fn prototype_hints(record: &TypeDbRecord) -> crate::NirFunctionHints {
    use crate::NirFunctionHints;
    let mut param_names = Vec::with_capacity(record.parameters.len());
    let mut param_type_names = std::collections::HashMap::new();
    for (index, parameter) in record.parameters.iter().enumerate() {
        param_names.push(parameter.name.clone());
        if !parameter.type_name.trim().is_empty() {
            param_type_names.insert(index, parameter.type_name.clone());
        }
    }
    NirFunctionHints {
        param_names,
        param_type_names,
        variadic_fixed_arity: record.variadic.then_some(record.parameters.len()),
        return_type_name: record
            .return_type
            .clone()
            .filter(|name| !name.trim().is_empty()),
        ..NirFunctionHints::default()
    }
}

pub fn aggregate_hint(record: &TypeDbRecord) -> Option<crate::NirStructTypeHint> {
    use crate::{NirStructFieldHint, NirStructTypeHint};
    if record.qualified_name.is_empty() || record.fields.is_empty() {
        return None;
    }
    let size = u32::try_from(record.layout.size).ok()?;
    let fields: Vec<NirStructFieldHint> = record
        .fields
        .iter()
        .filter(|field| !field.name.is_empty())
        .filter_map(|field| {
            Some(NirStructFieldHint {
                name: field.name.clone(),
                type_name: field.type_name.clone(),
                offset: u32::try_from(field.offset).ok()?,
                size: u32::try_from(field.size).ok()?,
            })
        })
        .collect();
    (!fields.is_empty()).then(|| NirStructTypeHint {
        name: record.qualified_name.clone(),
        size,
        fields,
    })
}

fn layout_semantics_equal(left: &ResolvedLayout, right: &ResolvedLayout) -> bool {
    left.size == right.size
        && left.alignment == right.alignment
        && left.fields == right.fields
        && left.enumerators == right.enumerators
        && left.parameters == right.parameters
        && left.return_type == right.return_type
        && left.return_type_canonical == right.return_type_canonical
        && left.variadic == right.variadic
        && left.underlying_type == right.underlying_type
}

fn usable_layout(resolution: &TypeResolution) -> Option<&ResolvedLayout> {
    let layouts = resolution
        .layouts
        .iter()
        .filter(|layout| layout.is_analysis_usable())
        .collect::<Vec<_>>();
    let chosen = layouts.iter().copied().min_by(|left, right| {
        left.dataset_id
            .cmp(&right.dataset_id)
            .then(left.entity_id.cmp(&right.entity_id))
    })?;
    // Multiple shards/builds may carry the same ABI layout (O0/O2/Os). Use it
    // only when every candidate agrees semantically; otherwise the target
    // build is not known here, so defer rather than guess.
    if layouts
        .iter()
        .all(|layout| layout_semantics_equal(chosen, layout))
    {
        Some(chosen)
    } else {
        None
    }
}

pub fn fkb_prototype_hints_from_resolution(
    resolution: &TypeResolution,
) -> Option<crate::NirFunctionHints> {
    use crate::NirFunctionHints;
    let layout = usable_layout(resolution)?;
    let mut param_names = Vec::with_capacity(layout.parameters.len());
    let mut param_type_names = std::collections::HashMap::new();
    for (index, parameter) in layout.parameters.iter().enumerate() {
        let name = parameter
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let type_name = parameter
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_owned();
        param_names.push(name);
        if !type_name.is_empty() {
            param_type_names.insert(index, type_name);
        }
    }
    let return_type_name = layout
        .return_type
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_owned);
    let variadic_fixed_arity = layout.variadic.then_some(layout.parameters.len());
    if param_names.is_empty()
        && param_type_names.is_empty()
        && return_type_name.is_none()
        && variadic_fixed_arity.is_none()
    {
        return None;
    }
    Some(NirFunctionHints {
        param_names,
        param_type_names,
        variadic_fixed_arity,
        return_type_name,
        ..Default::default()
    })
}

pub fn fkb_aggregate_hint_from_resolution(
    resolution: &TypeResolution,
) -> Option<crate::NirStructTypeHint> {
    use crate::{NirStructFieldHint, NirStructTypeHint};
    if !matches!(resolution.kind.as_str(), "struct" | "union")
        || resolution.qualified_name.is_empty()
    {
        return None;
    }
    let layout = usable_layout(resolution)?;
    let size = u32::try_from(layout.size?).ok()?;
    let fields: Vec<NirStructFieldHint> = layout
        .fields
        .iter()
        .filter_map(|field| {
            let name = field.get("name")?.as_str()?;
            if name.is_empty() {
                return None;
            }
            let type_name = field
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let offset = u32::try_from(field.get("offset")?.as_u64()?).ok()?;
            let size = u32::try_from(field.get("size")?.as_u64()?).ok()?;
            Some(NirStructFieldHint {
                name: name.to_owned(),
                type_name,
                offset,
                size,
            })
        })
        .collect();
    (!fields.is_empty()).then(|| NirStructTypeHint {
        name: resolution.qualified_name.clone(),
        size,
        fields,
    })
}

pub fn fkb_prototype_hints(binary: &LoadedBinary, symbol: &str) -> Option<crate::NirFunctionHints> {
    let knowledge = FissionKnowledge::from_env_cached()?;
    let context = fission_static::analysis::decomp::fkb_consumer_context(binary)?;
    let resolution = knowledge
        .resolve_prototype(symbol, &context)
        .ok()
        .flatten()?;
    fkb_prototype_hints_from_resolution(&resolution)
}

pub fn fkb_aggregate_hints(binary: &LoadedBinary) -> Vec<crate::NirStructTypeHint> {
    let Some(knowledge) = FissionKnowledge::from_env_cached() else {
        return Vec::new();
    };
    let Some(context) = fission_static::analysis::decomp::fkb_consumer_context(binary) else {
        return Vec::new();
    };
    let Ok(resolutions) = knowledge.resolve_aggregates(&context) else {
        return Vec::new();
    };
    resolutions
        .iter()
        .filter_map(fkb_aggregate_hint_from_resolution)
        .collect()
}

/// FKB prototypes take precedence when configured, falling back to legacy
/// FPK TypeDB tables.
pub fn prototype_hints_for_symbol(
    binary: &LoadedBinary,
    symbol: &str,
) -> Option<crate::NirFunctionHints> {
    if let Some(hints) = fkb_prototype_hints(binary, symbol) {
        return Some(hints);
    }
    prototype_for_symbol(symbol).map(prototype_hints)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_signatures::fpk::{CODEC_ZLIB, pack_with};
    use fission_signatures::typedb::TYPE_FPK_KIND;

    #[test]
    fn converts_typedb_prototype_to_function_hints() {
        let record = serde_json::json!({
            "schema_version": 1,
            "dataset": "types/test/1/linux-x86_64-gcc-13.3.0/O2",
            "type_id": "type:test:1:linux-x86_64:prototype:foo",
            "library": {"name": "test", "version": "1", "license": "MIT"},
            "kind": "prototype",
            "qualified_name": "foo",
            "layout": {"size": 0, "alignment": 0, "alignment_source": "none"},
            "fields": [],
            "enumerators": [],
            "underlying_type": null,
            "underlying_type_canonical": null,
            "return_type": "int",
            "return_type_canonical": "i32",
            "parameters": [
                {"name": "a", "type": "int", "canonical_type": "i32"},
                {"name": "b", "type": "unsigned char*", "canonical_type": "ptr(u8)"}
            ],
            "variadic": false,
            "associated_function_ids": ["function:test:1:linux-x86_64:test.o:foo"],
            "objects": ["test.o"],
            "source": {"file": "test.h", "line": 1},
            "structural_sha256": "0".repeat(64),
            "layout_sha256": "0".repeat(64)
        })
        .to_string();
        let pack = pack_with(
            &[format!("type:test:1:linux-x86_64:prototype:foo|{record}")],
            TYPE_FPK_KIND,
            CODEC_ZLIB,
            0,
            64 * 1024,
        );
        let db = TypeDatabase::from_bytes(pack, "types.fpk").expect("TypeDB");
        let proto = db.find_prototype("foo").expect("prototype");
        let hints = prototype_hints(proto);
        assert_eq!(hints.param_names, ["a", "b"]);
        assert_eq!(
            hints.param_type_names.get(&0).map(String::as_str),
            Some("int")
        );
        assert_eq!(
            hints.param_type_names.get(&1).map(String::as_str),
            Some("unsigned char*")
        );
        assert_eq!(hints.return_type_name.as_deref(), Some("int"));
        assert_eq!(hints.variadic_fixed_arity, None);
    }

    #[test]
    fn converts_typedb_struct_to_aggregate_hint() {
        let record = serde_json::json!({
            "schema_version": 1,
            "dataset": "types/test/1/linux-x86_64-gcc-13.3.0/O2",
            "type_id": "type:test:1:linux-x86_64:struct:item",
            "library": {"name": "test", "version": "1", "license": "MIT"},
            "kind": "struct",
            "qualified_name": "item",
            "layout": {"size": 16, "alignment": 8, "alignment_source": "inferred"},
            "fields": [
                {"name": "x", "type": "int", "canonical_type": "i32", "offset": 0, "size": 4},
                {"name": "", "type": "int", "canonical_type": "i32", "offset": 4, "size": 4},
                {"name": "ptr", "type": "unsigned char*", "canonical_type": "ptr(u8)", "offset": 8, "size": 8}
            ],
            "enumerators": [],
            "underlying_type": null,
            "underlying_type_canonical": null,
            "return_type": null,
            "return_type_canonical": null,
            "parameters": [],
            "variadic": false,
            "associated_function_ids": [],
            "objects": ["test.o"],
            "source": {"file": "test.h", "line": 1},
            "structural_sha256": "0".repeat(64),
            "layout_sha256": "0".repeat(64)
        })
        .to_string();
        let pack = pack_with(
            &[format!("type:test:1:linux-x86_64:struct:item|{record}")],
            TYPE_FPK_KIND,
            CODEC_ZLIB,
            0,
            64 * 1024,
        );
        let db = TypeDatabase::from_bytes(pack, "types.fpk").expect("TypeDB");
        let aggregate = db.find_aggregate("item");
        let hint = aggregate_hint(aggregate[0]).expect("aggregate hint");
        assert_eq!(hint.name, "item");
        assert_eq!(hint.size, 16);
        assert_eq!(hint.fields.len(), 2);
        assert_eq!(hint.fields[0].name, "x");
        assert_eq!(hint.fields[1].name, "ptr");
        assert_eq!(hint.fields[1].type_name, "unsigned char*");
        assert_eq!(hint.fields[1].offset, 8);
        assert_eq!(hint.fields[1].size, 8);
    }
    #[test]
    fn converts_fkb_prototype_and_struct_resolution_to_hints() {
        let generation = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-knowledge/tests/fixtures/mini-generation");
        let knowledge = FissionKnowledge::open(&generation).unwrap();
        let context = fission_knowledge::c_consumer_context();

        let prototype = knowledge
            .resolve_prototype("mini_add", &context)
            .unwrap()
            .expect("mini_add resolves");
        let hints = fkb_prototype_hints_from_resolution(&prototype).expect("prototype hints");
        assert_eq!(hints.return_type_name.as_deref(), Some("int"));
        assert_eq!(hints.param_names, ["a"]);
        assert_eq!(
            hints.param_type_names.get(&0).map(String::as_str),
            Some("int")
        );
        assert_eq!(hints.variadic_fixed_arity, None);

        let aggregates = knowledge.resolve_aggregates(&context).unwrap();
        assert!(
            aggregates
                .iter()
                .any(|item| item.qualified_name == "mini_struct")
        );
        let resolution = knowledge
            .resolve_type("mini_struct", &context)
            .unwrap()
            .expect("mini_struct resolves");
        let hint = fkb_aggregate_hint_from_resolution(&resolution).expect("aggregate hint");
        assert_eq!(hint.name, "mini_struct");
        assert_eq!(hint.size, 16);
        assert_eq!(hint.fields.len(), 1);
        assert_eq!(hint.fields[0].name, "first");
        assert_eq!(hint.fields[0].type_name, "int");
        assert_eq!(hint.fields[0].offset, 0);
        assert_eq!(hint.fields[0].size, 4);
    }
    #[test]
    fn fkb_type_hints_reject_semantically_ambiguous_layouts() {
        let generation = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-knowledge/tests/fixtures/mini-generation");
        let knowledge = FissionKnowledge::open(&generation).unwrap();
        let context = fission_knowledge::c_consumer_context();

        let aggregate = knowledge
            .resolve_type("mini_struct", &context)
            .unwrap()
            .expect("mini_struct resolves");
        // Duplicate identical layouts from another build are unambiguous.
        let mut identical = aggregate.clone();
        let mut duplicate = identical.layouts[0].clone();
        duplicate.dataset_id = "phase1/mini/1/linux-x86_64-gcc-13.3.0/O0".to_owned();
        duplicate.entity_id = "typelayout:mini:duplicate".to_owned();
        identical.layouts.push(duplicate);
        assert!(fkb_aggregate_hint_from_resolution(&identical).is_some());

        // Different size or fields must defer application.
        let mut conflicting = aggregate;
        let mut changed = conflicting.layouts[0].clone();
        changed.dataset_id = "phase1/mini/1/linux-x86_64-gcc-13.3.0/O0".to_owned();
        changed.entity_id = "typelayout:mini:conflict".to_owned();
        changed.size = Some(32);
        conflicting.layouts.push(changed);
        assert!(fkb_aggregate_hint_from_resolution(&conflicting).is_none());

        let prototype = knowledge
            .resolve_prototype("mini_add", &context)
            .unwrap()
            .expect("mini_add resolves");
        assert!(fkb_prototype_hints_from_resolution(&prototype).is_some());
        let mut conflicting_prototype = prototype;
        let mut changed = conflicting_prototype.layouts[0].clone();
        changed.dataset_id = "phase1/mini/1/linux-x86_64-gcc-13.3.0/O0".to_owned();
        changed.entity_id = "typelayout:mini:prototype-conflict".to_owned();
        changed.return_type = Some("unsigned long".to_owned());
        conflicting_prototype.layouts.push(changed);
        assert!(fkb_prototype_hints_from_resolution(&conflicting_prototype).is_none());
    }
}
