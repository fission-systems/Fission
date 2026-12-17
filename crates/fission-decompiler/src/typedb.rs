//! Runtime consumer for native TypeDB FPK kind 21 tables.
//!
//! Provides function prototype hints for FunctionDB-identified functions and
//! struct/union layout hints for aggregate field-name recovery.

use fission_core::resources::ResourceProvider;
use fission_signatures::typedb::{TypeDatabase, TypeDbRecord, discover_type_databases};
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
}
