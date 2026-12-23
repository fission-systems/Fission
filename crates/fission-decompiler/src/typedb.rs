//! Runtime consumer for native TypeDB FPK kind 21 tables.
//!
//! Provides function prototype hints for FunctionDB-identified functions and
//! struct/union layout hints for aggregate field-name recovery.

use fission_core::resources::ResourceProvider;
use fission_knowledge::{
    ConsumerContext, FKB_SOURCE, FissionKnowledge, KnowledgeProvenance, LEGACY_TYPEDB_SOURCE,
    ResolvedLayout, TypeResolution, legacy_knowledge_provenance_enabled,
};
use fission_loader::loader::LoadedBinary;
use fission_signatures::typedb::{TypeDatabase, TypeDbRecord, discover_type_databases};
use serde_json::Value;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};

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

pub fn typedef_records() -> impl Iterator<Item = &'static TypeDbRecord> {
    type_databases()
        .iter()
        .flat_map(|database| database.typedefs())
}

fn is_c_identifier(token: &str) -> bool {
    let mut chars = token.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Normalize GCC/DWARF C type spellings into canonical C syntax where
/// unambiguous (for example `"long unsigned int"` -> `"unsigned long"` and
/// `"z_stream*"` -> `"z_stream *"`).
pub fn normalize_c_type_spelling(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('(') || trimmed.contains('[') {
        return trimmed.to_owned();
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    for ch in trimmed.chars() {
        if ch == '*' {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            tokens.push("*".to_owned());
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
        } else {
            current.push(ch);
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    let first_star = tokens.iter().position(|t| t == "*").unwrap_or(tokens.len());
    let base = normalize_c_base_specifiers(&tokens[..first_star]);
    if first_star == tokens.len() {
        return base;
    }
    let mut out = base;
    for token in &tokens[first_star..] {
        out.push(' ');
        out.push_str(token);
    }
    out
}

fn normalize_c_base_specifiers(tokens: &[String]) -> String {
    let mut qualifiers = Vec::new();
    let mut specifiers = Vec::new();
    for token in tokens {
        if matches!(token.as_str(), "const" | "volatile" | "restrict") {
            qualifiers.push(token.as_str());
        } else {
            specifiers.push(token.as_str());
        }
    }
    if specifiers.is_empty()
        || !specifiers.iter().all(|s| {
            matches!(
                *s,
                "signed" | "unsigned" | "char" | "short" | "int" | "long"
            )
        })
    {
        return tokens.join(" ");
    }
    let mut has_signed = false;
    let mut has_unsigned = false;
    let mut has_char = false;
    let mut has_short = false;
    let mut long_count = 0usize;
    let mut has_int = false;
    for s in &specifiers {
        match *s {
            "signed" => has_signed = true,
            "unsigned" => has_unsigned = true,
            "char" => has_char = true,
            "short" => has_short = true,
            "long" => long_count += 1,
            "int" => has_int = true,
            _ => {}
        }
    }
    if has_signed && has_unsigned {
        return tokens.join(" ");
    }
    let mut out = qualifiers;
    if has_unsigned {
        out.push("unsigned");
    } else if has_signed && (has_char || (!has_short && long_count == 0)) {
        out.push("signed");
    }
    if has_char {
        out.push("char");
    } else if has_short {
        out.push("short");
    } else if long_count >= 2 {
        out.push("long");
        out.push("long");
    } else if long_count == 1 {
        out.push("long");
    } else if has_int || (!has_unsigned && !has_signed) {
        out.push("int");
    }
    out.join(" ")
}

/// Parse a C function-pointer typedef (`RET (*)(PARAM, ...)`) into
/// [`crate::NirFunctionType`].
pub fn parse_function_pointer_typedef(raw: &str) -> Option<crate::NirFunctionType> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains("<anonymous>") {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut depth = 0usize;
    let mut fn_ptr_span: Option<(usize, usize)> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                if depth == 0 {
                    let mut j = i + 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'*' {
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if j < bytes.len() && bytes[j] == b')' {
                            fn_ptr_span = Some((i, j + 1));
                            break;
                        }
                    }
                }
                depth += 1;
            }
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    let (star_open, star_close) = fn_ptr_span?;
    let return_raw = trimmed[..star_open].trim();
    if return_raw.is_empty() {
        return None;
    }
    let params_outer = trimmed[star_close..].trim();
    let inner = params_outer.strip_prefix('(')?.strip_suffix(')')?.trim();
    let mut param_types = Vec::new();
    let mut variadic = false;
    if !inner.is_empty() && inner != "void" {
        let mut p_depth = 0usize;
        let mut start = 0usize;
        let mut parts = Vec::new();
        for (idx, ch) in inner.char_indices() {
            match ch {
                '(' => p_depth += 1,
                ')' => {
                    if p_depth == 0 {
                        return None;
                    }
                    p_depth -= 1;
                }
                ',' if p_depth == 0 => {
                    parts.push(inner[start..idx].trim());
                    start = idx + 1;
                }
                _ => {}
            }
        }
        if p_depth != 0 {
            return None;
        }
        parts.push(inner[start..].trim());
        for part in parts {
            if part == "..." {
                variadic = true;
            } else if part.is_empty() {
                return None;
            } else {
                param_types.push(normalize_c_type_spelling(part));
            }
        }
    }
    Some(crate::NirFunctionType {
        return_type: normalize_c_type_spelling(return_raw),
        param_types,
        variadic,
    })
}

/// Extract identifier tokens that may refer to typedefs from a C type spelling.
/// Tags immediately following `struct`, `union`, `enum`, or `class` are skipped.
pub(crate) fn type_identifier_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut skip_next_tag = false;
    let mut current = String::new();
    let flush = |word: &mut String, skip_next_tag: &mut bool, out: &mut Vec<String>| {
        if word.is_empty() {
            return;
        }
        let token = std::mem::take(word);
        if *skip_next_tag {
            *skip_next_tag = false;
            return;
        }
        if matches!(token.as_str(), "struct" | "union" | "enum" | "class") {
            *skip_next_tag = true;
            return;
        }
        if matches!(
            token.as_str(),
            "const"
                | "volatile"
                | "restrict"
                | "signed"
                | "unsigned"
                | "char"
                | "short"
                | "int"
                | "long"
                | "float"
                | "double"
                | "void"
                | "_Bool"
                | "bool"
                | "size_t"
                | "ptrdiff_t"
                | "intptr_t"
                | "uintptr_t"
                | "int8_t"
                | "int16_t"
                | "int32_t"
                | "int64_t"
                | "uint8_t"
                | "uint16_t"
                | "uint32_t"
                | "uint64_t"
                | "anonymous"
        ) {
            return;
        }
        if is_c_identifier(&token) {
            out.push(token);
        }
    };
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            current.push(ch);
        } else {
            flush(&mut current, &mut skip_next_tag, &mut tokens);
        }
    }
    flush(&mut current, &mut skip_next_tag, &mut tokens);
    tokens
}

fn resolve_pointer_alias_from_typedefs(
    name: &str,
    typedef_aliases: &std::collections::HashMap<String, String>,
) -> Option<crate::NirPointerTypeAlias> {
    let mut visited = std::collections::HashSet::new();
    let mut current = name;
    let mut depth: u8 = 0;
    for _ in 0..16 {
        if !visited.insert(current) {
            return None;
        }
        let raw = typedef_aliases.get(current)?.trim();
        if raw.is_empty() || raw.contains("<anonymous>") || raw.contains('(') || raw.contains('[') {
            return None;
        }
        let mut s = raw;
        loop {
            let trimmed = s.trim_end();
            if let Some(rest) = trimmed.strip_suffix("const") {
                s = rest;
            } else if let Some(rest) = trimmed.strip_suffix("volatile") {
                s = rest;
            } else if let Some(rest) = trimmed.strip_suffix("restrict") {
                s = rest;
            } else if let Some(rest) = trimmed.strip_suffix('*') {
                depth = depth.checked_add(1)?;
                s = rest;
            } else {
                break;
            }
        }
        let mut inner = s.trim();
        loop {
            if let Some(rest) = inner.strip_prefix("const ") {
                inner = rest.trim_start();
            } else if let Some(rest) = inner.strip_prefix("volatile ") {
                inner = rest.trim_start();
            } else if let Some(rest) = inner.strip_prefix("restrict ") {
                inner = rest.trim_start();
            } else {
                break;
            }
        }
        if inner.contains('*') || inner.is_empty() {
            return None;
        }
        if let Some(tag) = inner
            .strip_prefix("struct ")
            .or_else(|| inner.strip_prefix("union "))
            .or_else(|| inner.strip_prefix("class "))
        {
            let tag = tag.trim();
            return (depth > 0 && is_c_identifier(tag)).then(|| crate::NirPointerTypeAlias {
                pointee_name: tag.to_owned(),
                pointer_depth: depth,
            });
        }
        if typedef_aliases.contains_key(inner) {
            current = inner;
            continue;
        }
        return (depth > 0).then(|| crate::NirPointerTypeAlias {
            pointee_name: inner.to_owned(),
            pointer_depth: depth,
        });
    }
    None
}

fn collect_unambiguous_legacy_typedefs() -> std::collections::HashMap<String, String> {
    collect_unambiguous_typedefs_from_records(typedef_records())
}

fn collect_unambiguous_typedefs_from_records<'a>(
    records: impl IntoIterator<Item = &'a TypeDbRecord>,
) -> std::collections::HashMap<String, String> {
    let mut grouped: std::collections::BTreeMap<String, (Option<u64>, Option<String>, bool)> =
        std::collections::BTreeMap::new();
    for record in records {
        if record.qualified_name.is_empty() {
            continue;
        }
        let underlying = record
            .underlying_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let size = Some(record.layout.size);
        let entry = grouped
            .entry(record.qualified_name.clone())
            .or_insert_with(|| (size, underlying.clone(), true));
        if entry.0 != size || entry.1 != underlying {
            entry.2 = false;
        }
    }
    grouped
        .into_iter()
        .filter_map(|(name, (_, underlying, consistent))| {
            let underlying = underlying?;
            if !consistent || underlying.contains("<anonymous>") {
                return None;
            }
            Some((name, normalize_c_type_spelling(&underlying)))
        })
        .collect()
}

/// What FKB says about one typedef name.
enum TypedefDecision {
    /// FKB has no usable opinion; whatever legacy TypeDB says stands.
    Undecided,
    /// The underlying spelling FKB selected.
    Defined(String),
    /// Ambiguous, rejected or anonymous: neither source may define the name.
    Blocked,
}

fn fkb_typedef_decision(
    knowledge: &FissionKnowledge,
    consumer_context: &ConsumerContext,
    name: &str,
) -> TypedefDecision {
    let Ok(Some(resolution)) = knowledge.resolve_type_unfiltered(name, consumer_context) else {
        return TypedefDecision::Undecided;
    };
    if resolution.kind != "typedef" {
        return TypedefDecision::Undecided;
    }
    match select_usable_layout(&resolution) {
        LayoutSelection::Selected(layout) => match layout
            .underlying_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) if raw.contains("<anonymous>") => TypedefDecision::Blocked,
            Some(raw) => TypedefDecision::Defined(normalize_c_type_spelling(raw)),
            None => TypedefDecision::Undecided,
        },
        LayoutSelection::Ambiguous { .. } | LayoutSelection::Rejected { .. } => {
            TypedefDecision::Blocked
        }
        LayoutSelection::NotFound => TypedefDecision::Undecided,
    }
}

/// Apply FKB's decision to every name reachable from `seed_names`, on top of
/// the legacy definitions in `resolved`.
fn follow_typedef_definitions(
    mut resolved: std::collections::HashMap<String, String>,
    seed_names: &[String],
    mut decide: impl FnMut(&str) -> TypedefDecision,
) -> std::collections::HashMap<String, String> {
    let mut queue: std::collections::VecDeque<String> = seed_names.iter().cloned().collect();
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    while let Some(name) = queue.pop_front() {
        if !is_c_identifier(&name) || !visited.insert(name.clone()) {
            continue;
        }
        match decide(&name) {
            TypedefDecision::Defined(underlying) => {
                resolved.insert(name.clone(), underlying);
            }
            TypedefDecision::Blocked => {
                resolved.remove(&name);
            }
            TypedefDecision::Undecided => {}
        }
        // Whichever source's definition survives, the names it refers to need
        // a decision of their own.
        if let Some(underlying) = resolved.get(&name) {
            queue.extend(type_identifier_tokens(underlying));
        }
    }
    resolved
}

/// Whether `name` has a definition that can be declared, and so has every name
/// that definition refers to. `seen` holds the answers found so far.
fn typedef_is_defined<'a>(
    name: &str,
    resolved: &'a std::collections::HashMap<String, String>,
    seen: &mut std::collections::HashMap<&'a str, bool>,
) -> bool {
    let Some((name, underlying)) = resolved.get_key_value(name) else {
        return false;
    };
    if let Some(&defined) = seen.get(name.as_str()) {
        return defined;
    }
    // Undefined until proven otherwise, so a cycle back to `name` fails.
    seen.insert(name, false);
    // An array, or a function pointer that does not parse, cannot be declared
    // from its spelling.
    let defined = (!underlying.contains(['(', '['])
        || parse_function_pointer_typedef(underlying).is_some())
        && type_identifier_tokens(underlying)
            .iter()
            .all(|dep| typedef_is_defined(dep, resolved, seen));
    seen.insert(name, defined);
    defined
}

/// Turn the surviving typedef definitions into the database hints, leaving a
/// name the program declares to the program.
fn apply_typedef_definitions(
    context: &mut crate::NirTypeContext,
    resolved: std::collections::HashMap<String, String>,
) {
    let mut seen = std::collections::HashMap::new();
    for (name, underlying) in &resolved {
        let Some(function_type) = parse_function_pointer_typedef(underlying) else {
            continue;
        };
        if !context.function_type_aliases.contains_key(name)
            && typedef_is_defined(name, &resolved, &mut seen)
        {
            context
                .database_typedefs
                .function_aliases
                .entry(name.clone())
                .or_insert(function_type);
        }
    }

    for (name, underlying) in &resolved {
        if context.function_type_aliases.contains_key(name)
            || context
                .database_typedefs
                .function_aliases
                .contains_key(name)
        {
            continue;
        }
        if !context.pointer_type_aliases.contains_key(name)
            && let Some(alias) = resolve_pointer_alias_from_typedefs(name, &resolved)
        {
            context
                .database_typedefs
                .pointer_aliases
                .entry(name.clone())
                .or_insert(alias);
        }
        context
            .database_typedefs
            .definitions
            .entry(name.clone())
            .or_insert_with(|| underlying.clone());
    }
}

/// Whether `binary` carries debug info that declares its types.
fn binary_declares_types(binary: &LoadedBinary) -> bool {
    !binary.dwarf_functions.is_empty()
        || !binary.dwarf_function_types.is_empty()
        || !binary.dwarf_pointer_types.is_empty()
        || !binary.pdb_functions.is_empty()
        || binary
            .sections
            .iter()
            .any(|section| section.name.ends_with("debug_info"))
}

/// Resolve typedef, function-pointer typedef, and pointer typedef hints from
/// FKB v2 and legacy TypeDB into `context`, preserving existing DWARF/user
/// entries. Ambiguous or rejected FKB typedefs block legacy fallback.
pub fn populate_typedef_hints(
    binary: &LoadedBinary,
    context: &mut crate::NirTypeContext,
    seed_names: &[String],
) {
    add_database_typedefs(binary, context, || {
        let mut resolved = collect_unambiguous_legacy_typedefs();
        if let Some(knowledge) = FissionKnowledge::from_env_cached()
            && let Some(consumer_context) =
                fission_static::analysis::decomp::fkb_consumer_context(binary)
        {
            resolved = follow_typedef_definitions(resolved, seed_names, |name| {
                fkb_typedef_decision(&knowledge, &consumer_context, name)
            });
        }
        resolved
    });
}

/// Add the typedefs `load` returns, unless `binary` declares its own types.
///
/// The database describes libraries in general. A binary that carries debug
/// info declares its own types, including typedefs that are not recorded
/// here, so no database typedef may stand in for one.
fn add_database_typedefs(
    binary: &LoadedBinary,
    context: &mut crate::NirTypeContext,
    load: impl FnOnce() -> std::collections::HashMap<String, String>,
) {
    if !binary_declares_types(binary) {
        apply_typedef_definitions(context, load());
    }
}

fn legacy_knowledge_id(record: &TypeDbRecord) -> String {
    format!("legacy-typedb:{}", record.type_id)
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
    let mut hints = NirFunctionHints {
        param_names,
        param_type_names,
        variadic_fixed_arity: record.variadic.then_some(record.parameters.len()),
        return_type_name: record
            .return_type
            .clone()
            .filter(|name| !name.trim().is_empty()),
        ..NirFunctionHints::default()
    };
    if legacy_knowledge_provenance_enabled() {
        use crate::midend_core::ir::NirHintSourceTags;
        let knowledge_id = legacy_knowledge_id(record);
        let mut tags = NirHintSourceTags::default();
        for (index, name) in hints.param_names.iter().enumerate() {
            if !name.trim().is_empty() {
                tags.param_names.insert(index, knowledge_id.clone());
            }
        }
        for (index, type_name) in &hints.param_type_names {
            if !type_name.trim().is_empty() {
                tags.param_type_names.insert(*index, knowledge_id.clone());
            }
        }
        if hints
            .return_type_name
            .as_deref()
            .is_some_and(|name| !name.trim().is_empty())
        {
            tags.return_type_name = Some(knowledge_id);
        }
        hints.knowledge_sources = tags;
    }
    hints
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
        knowledge_id: legacy_knowledge_provenance_enabled().then(|| legacy_knowledge_id(record)),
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

/// One selected FKB type hint together with the original claim provenance.
#[derive(Debug, Clone)]
pub struct FkbHintSelection<T> {
    pub hints: T,
    pub provenance: KnowledgeProvenance,
    pub structural_provenance: KnowledgeProvenance,
}

/// Outcome of resolving FKB type knowledge for a consumer target.
#[derive(Debug, Clone)]
pub enum KnowledgeResolution<T> {
    Resolved(T),
    NotFound,
    Ambiguous {
        reason: String,
        candidates: Vec<KnowledgeProvenance>,
    },
    Rejected {
        reason: String,
        candidates: Vec<KnowledgeProvenance>,
    },
}

enum LayoutSelection<'a> {
    Selected(&'a ResolvedLayout),
    NotFound,
    Ambiguous {
        reason: String,
        candidates: Vec<KnowledgeProvenance>,
    },
    Rejected {
        reason: String,
        candidates: Vec<KnowledgeProvenance>,
    },
}

fn select_usable_layout(resolution: &TypeResolution) -> LayoutSelection<'_> {
    let usable = resolution
        .layouts
        .iter()
        .filter(|layout| layout.is_analysis_usable())
        .collect::<Vec<_>>();
    if usable.is_empty() {
        if resolution.layouts.is_empty() {
            return LayoutSelection::NotFound;
        }
        return LayoutSelection::Rejected {
            reason: "no analysis-usable layout under consumer trust policy".to_owned(),
            candidates: resolution
                .layouts
                .iter()
                .map(|layout| layout.provenance.clone())
                .collect(),
        };
    }
    let chosen = usable
        .iter()
        .copied()
        .min_by(|left, right| {
            left.dataset_id
                .cmp(&right.dataset_id)
                .then(left.entity_id.cmp(&right.entity_id))
        })
        .expect("non-empty usable layouts");
    // Multiple shards/builds may carry the same ABI layout (O0/O2/Os). Use it
    // only when every candidate agrees semantically; otherwise the target
    // build is not known here, so defer rather than guess.
    if usable
        .iter()
        .all(|layout| layout_semantics_equal(chosen, layout))
    {
        LayoutSelection::Selected(chosen)
    } else {
        LayoutSelection::Ambiguous {
            reason: "conflicting layout semantics across build shards".to_owned(),
            candidates: usable
                .iter()
                .map(|layout| layout.provenance.clone())
                .collect(),
        }
    }
}

fn prototype_hints_for_layout(
    layout: &ResolvedLayout,
    knowledge_id: Option<&str>,
) -> Option<crate::NirFunctionHints> {
    use crate::NirFunctionHints;
    use crate::midend_core::ir::NirHintSourceTags;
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
    let mut hints = NirFunctionHints {
        param_names,
        param_type_names,
        variadic_fixed_arity,
        return_type_name,
        ..Default::default()
    };
    if let Some(knowledge_id) = knowledge_id {
        let mut tags = NirHintSourceTags::default();
        for (index, name) in hints.param_names.iter().enumerate() {
            if !name.trim().is_empty() {
                tags.param_names.insert(index, knowledge_id.to_owned());
            }
        }
        for (index, type_name) in &hints.param_type_names {
            if !type_name.trim().is_empty() {
                tags.param_type_names
                    .insert(*index, knowledge_id.to_owned());
            }
        }
        if hints
            .return_type_name
            .as_deref()
            .is_some_and(|name| !name.trim().is_empty())
        {
            tags.return_type_name = Some(knowledge_id.to_owned());
        }
        hints.knowledge_sources = tags;
    }
    Some(hints)
}

pub fn fkb_prototype_hints_from_resolution(
    resolution: &TypeResolution,
) -> Option<crate::NirFunctionHints> {
    match select_usable_layout(resolution) {
        LayoutSelection::Selected(layout) => {
            prototype_hints_for_layout(layout, Some(layout.provenance.entity_id.as_str()))
        }
        _ => None,
    }
}

fn aggregate_hint_for_layout(
    resolution: &TypeResolution,
    layout: &ResolvedLayout,
) -> Option<crate::NirStructTypeHint> {
    use crate::{NirStructFieldHint, NirStructTypeHint};
    if !matches!(resolution.kind.as_str(), "struct" | "union")
        || resolution.qualified_name.is_empty()
    {
        return None;
    }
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
        knowledge_id: Some(layout.provenance.entity_id.clone()),
    })
}

pub fn fkb_aggregate_hint_from_resolution(
    resolution: &TypeResolution,
) -> Option<crate::NirStructTypeHint> {
    match select_usable_layout(resolution) {
        LayoutSelection::Selected(layout) => aggregate_hint_for_layout(resolution, layout),
        _ => None,
    }
}

pub fn fkb_prototype_resolution(
    binary: &LoadedBinary,
    symbol: &str,
) -> KnowledgeResolution<FkbHintSelection<crate::NirFunctionHints>> {
    let Some(knowledge) = FissionKnowledge::from_env_cached() else {
        return KnowledgeResolution::NotFound;
    };
    let Some(context) = fission_static::analysis::decomp::fkb_consumer_context(binary) else {
        return KnowledgeResolution::NotFound;
    };
    let resolution = match knowledge.resolve_prototype_unfiltered(symbol, &context) {
        Ok(Some(resolution)) => resolution,
        Ok(None) => return KnowledgeResolution::NotFound,
        Err(error) => {
            return KnowledgeResolution::Rejected {
                reason: format!("FKB prototype resolution failed: {error}"),
                candidates: Vec::new(),
            };
        }
    };
    match select_usable_layout(&resolution) {
        LayoutSelection::Selected(layout) => {
            let Some(hints) =
                prototype_hints_for_layout(layout, Some(layout.provenance.entity_id.as_str()))
            else {
                return KnowledgeResolution::NotFound;
            };
            KnowledgeResolution::Resolved(FkbHintSelection {
                hints,
                provenance: layout.provenance.clone(),
                structural_provenance: resolution.provenance,
            })
        }
        LayoutSelection::NotFound => KnowledgeResolution::NotFound,
        LayoutSelection::Ambiguous { reason, candidates } => {
            KnowledgeResolution::Ambiguous { reason, candidates }
        }
        LayoutSelection::Rejected { reason, candidates } => {
            KnowledgeResolution::Rejected { reason, candidates }
        }
    }
}

pub fn fkb_prototype_hints(binary: &LoadedBinary, symbol: &str) -> Option<crate::NirFunctionHints> {
    match fkb_prototype_resolution(binary, symbol) {
        KnowledgeResolution::Resolved(selected) => Some(selected.hints),
        _ => None,
    }
}

#[derive(Debug, Clone)]
pub struct FkbAggregateIssue {
    pub name: Option<String>,
    pub reason: String,
    pub candidates: Vec<KnowledgeProvenance>,
}

#[derive(Debug, Clone, Default)]
pub struct FkbAggregateHintSet {
    pub resolved: Vec<FkbHintSelection<crate::NirStructTypeHint>>,
    pub ambiguous: Vec<FkbAggregateIssue>,
    pub rejected: Vec<FkbAggregateIssue>,
}

/// The FKB aggregates for the target of `binary`.
///
/// The set covers the whole knowledge base, and every function of a binary asks
/// for it, so it is built once per knowledge base and target.
pub fn fkb_aggregate_hint_set(binary: &LoadedBinary) -> Arc<FkbAggregateHintSet> {
    let Some(knowledge) = FissionKnowledge::from_env_cached() else {
        return Arc::default();
    };
    let Some(context) = fission_static::analysis::decomp::fkb_consumer_context(binary) else {
        return Arc::default();
    };
    shared_aggregate_hint_set(&knowledge, &context)
}

struct SharedAggregates {
    /// Kept alive, so that another knowledge base cannot get its address.
    knowledge: Arc<FissionKnowledge>,
    context: String,
    hints: Arc<FkbAggregateHintSet>,
}

fn shared_aggregate_hint_set(
    knowledge: &Arc<FissionKnowledge>,
    context: &ConsumerContext,
) -> Arc<FkbAggregateHintSet> {
    static SHARED: Mutex<Vec<SharedAggregates>> = Mutex::new(Vec::new());
    let key = format!("{context:?}");
    // Held while the set is built: threads that arrive meanwhile wait for it
    // instead of each building their own.
    let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(known) = shared
        .iter()
        .find(|known| Arc::ptr_eq(&known.knowledge, knowledge) && known.context == key)
    {
        return Arc::clone(&known.hints);
    }
    let hints = Arc::new(build_aggregate_hint_set(knowledge, context));
    shared.push(SharedAggregates {
        knowledge: Arc::clone(knowledge),
        context: key,
        hints: Arc::clone(&hints),
    });
    hints
}

fn build_aggregate_hint_set(
    knowledge: &FissionKnowledge,
    context: &ConsumerContext,
) -> FkbAggregateHintSet {
    let mut set = FkbAggregateHintSet::default();
    let Ok(resolutions) = knowledge.resolve_aggregates_unfiltered(context) else {
        return set;
    };
    for resolution in resolutions {
        if !matches!(resolution.kind.as_str(), "struct" | "union") {
            continue;
        }
        match select_usable_layout(&resolution) {
            LayoutSelection::Selected(layout) => {
                if let Some(hints) = aggregate_hint_for_layout(&resolution, layout) {
                    set.resolved.push(FkbHintSelection {
                        hints,
                        provenance: layout.provenance.clone(),
                        structural_provenance: resolution.provenance,
                    });
                }
            }
            LayoutSelection::NotFound => {}
            LayoutSelection::Ambiguous { reason, candidates } => {
                set.ambiguous.push(FkbAggregateIssue {
                    name: Some(resolution.qualified_name),
                    reason,
                    candidates,
                });
            }
            LayoutSelection::Rejected { reason, candidates } => {
                set.rejected.push(FkbAggregateIssue {
                    name: Some(resolution.qualified_name),
                    reason,
                    candidates,
                });
            }
        }
    }
    set
}

pub fn fkb_aggregate_hints(binary: &LoadedBinary) -> Vec<crate::NirStructTypeHint> {
    fkb_aggregate_hint_set(binary)
        .resolved
        .iter()
        .map(|selected| selected.hints.clone())
        .collect()
}

/// Distinguishes a missing FKB prototype (legacy fallback allowed) from an
/// ambiguous or rejected FKB result (fallback does not mask the conflict).
#[derive(Debug, Clone)]
pub enum PrototypeHintOutcome {
    Resolved {
        hints: crate::NirFunctionHints,
        source: &'static str,
        knowledge_id: Option<String>,
        provenance: Option<KnowledgeProvenance>,
        structural_provenance: Option<KnowledgeProvenance>,
    },
    NotFound,
    Ambiguous {
        reason: String,
        candidates: Vec<KnowledgeProvenance>,
    },
    Rejected {
        reason: String,
        candidates: Vec<KnowledgeProvenance>,
    },
}

impl PrototypeHintOutcome {
    pub fn into_hints(self) -> Option<crate::NirFunctionHints> {
        match self {
            Self::Resolved { hints, .. } => Some(hints),
            _ => None,
        }
    }
}

pub fn prototype_hint_outcome(binary: &LoadedBinary, symbol: &str) -> PrototypeHintOutcome {
    match fkb_prototype_resolution(binary, symbol) {
        KnowledgeResolution::Resolved(selected) => {
            let knowledge_id = Some(selected.provenance.entity_id.clone());
            PrototypeHintOutcome::Resolved {
                hints: selected.hints,
                source: FKB_SOURCE,
                knowledge_id,
                provenance: Some(selected.provenance),
                structural_provenance: Some(selected.structural_provenance),
            }
        }
        KnowledgeResolution::Ambiguous { reason, candidates } => {
            PrototypeHintOutcome::Ambiguous { reason, candidates }
        }
        KnowledgeResolution::Rejected { reason, candidates } => {
            PrototypeHintOutcome::Rejected { reason, candidates }
        }
        KnowledgeResolution::NotFound => match prototype_for_symbol(symbol) {
            Some(record) => PrototypeHintOutcome::Resolved {
                hints: prototype_hints(record),
                source: LEGACY_TYPEDB_SOURCE,
                knowledge_id: legacy_knowledge_provenance_enabled()
                    .then(|| legacy_knowledge_id(record)),
                provenance: None,
                structural_provenance: None,
            },
            None => PrototypeHintOutcome::NotFound,
        },
    }
}

/// FKB prototypes take precedence when configured, falling back to legacy
/// FPK TypeDB tables only when FKB has no prototype for the symbol.
pub fn prototype_hints_for_symbol(
    binary: &LoadedBinary,
    symbol: &str,
) -> Option<crate::NirFunctionHints> {
    prototype_hint_outcome(binary, symbol).into_hints()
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
    fn aggregate_hints_are_built_once_per_knowledge_base_and_target() {
        let generation = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-knowledge/tests/fixtures/mini-generation");
        let open = || Arc::new(FissionKnowledge::open(&generation).unwrap());
        let (knowledge, other_knowledge) = (open(), open());
        let context = fission_knowledge::c_consumer_context();
        let mut other_context = context.clone();
        other_context.targets[0].os = "freebsd".to_owned();

        let hints = shared_aggregate_hint_set(&knowledge, &context);
        assert_eq!(hints.resolved.len(), 1);
        assert_eq!(hints.resolved[0].hints.name, "mini_struct");
        let again = shared_aggregate_hint_set(&knowledge, &context);
        assert!(Arc::ptr_eq(&hints, &again));

        let other_target = shared_aggregate_hint_set(&knowledge, &other_context);
        assert!(other_target.resolved.is_empty());
        let other_base = shared_aggregate_hint_set(&other_knowledge, &context);
        assert!(!Arc::ptr_eq(&hints, &other_base));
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
    #[test]
    fn layout_selection_distinguishes_not_found_ambiguous_and_rejected() {
        let generation = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../fission-knowledge/tests/fixtures/mini-generation");
        let knowledge = FissionKnowledge::open(&generation).unwrap();
        let context = fission_knowledge::c_consumer_context();
        let resolution = knowledge
            .resolve_type("mini_struct", &context)
            .unwrap()
            .expect("mini_struct resolves");

        let mut empty = resolution.clone();
        empty.layouts.clear();
        assert!(matches!(
            select_usable_layout(&empty),
            LayoutSelection::NotFound
        ));

        let mut conflicting = resolution.clone();
        let mut changed = conflicting.layouts[0].clone();
        changed.dataset_id = "phase1/mini/1/linux-x86_64-gcc-13.3.0/O0".to_owned();
        changed.entity_id = "typelayout:mini:conflict".to_owned();
        changed.size = Some(32);
        conflicting.layouts.push(changed);
        assert!(matches!(
            select_usable_layout(&conflicting),
            LayoutSelection::Ambiguous { .. }
        ));

        let mut rejected = resolution;
        for layout in &mut rejected.layouts {
            layout.trust.consumer_policy = "blocked".to_owned();
        }
        assert!(matches!(
            select_usable_layout(&rejected),
            LayoutSelection::Rejected { .. }
        ));
    }

    #[test]
    fn normalizes_c_typedef_spellings_and_parses_function_pointers() {
        assert_eq!(
            normalize_c_type_spelling("long unsigned int"),
            "unsigned long"
        );
        assert_eq!(
            normalize_c_type_spelling("short unsigned int"),
            "unsigned short"
        );
        assert_eq!(
            normalize_c_type_spelling("long long unsigned int"),
            "unsigned long long"
        );
        assert_eq!(normalize_c_type_spelling("unsigned char"), "unsigned char");
        assert_eq!(normalize_c_type_spelling("z_stream*"), "z_stream *");
        assert_eq!(normalize_c_type_spelling("const void*"), "const void *");

        assert_eq!(
            parse_function_pointer_typedef("voidpf (*)(voidpf, uInt, uInt)"),
            Some(crate::NirFunctionType {
                return_type: "voidpf".to_owned(),
                param_types: vec!["voidpf".to_owned(), "uInt".to_owned(), "uInt".to_owned()],
                variadic: false,
            })
        );
        assert_eq!(
            parse_function_pointer_typedef("unsigned int (*)(void*, unsigned char**)"),
            Some(crate::NirFunctionType {
                return_type: "unsigned int".to_owned(),
                param_types: vec!["void *".to_owned(), "unsigned char * *".to_owned()],
                variadic: false,
            })
        );
        assert_eq!(
            parse_function_pointer_typedef("int (*)(void)"),
            Some(crate::NirFunctionType {
                return_type: "int".to_owned(),
                param_types: vec![],
                variadic: false,
            })
        );
        assert_eq!(
            parse_function_pointer_typedef("int (*)(const char*, ...)"),
            Some(crate::NirFunctionType {
                return_type: "int".to_owned(),
                param_types: vec!["const char *".to_owned()],
                variadic: true,
            })
        );
        assert!(parse_function_pointer_typedef("enum <anonymous> (*)(int)").is_none());
        assert!(parse_function_pointer_typedef("unsigned long").is_none());
    }

    #[test]
    fn resolves_chained_pointer_typedefs_and_rejects_cycles_and_scalars() {
        let map = std::collections::HashMap::from([
            ("Byte".to_owned(), "unsigned char".to_owned()),
            ("Bytef".to_owned(), "Byte".to_owned()),
            ("z_stream".to_owned(), "struct z_stream_s".to_owned()),
            ("z_streamp".to_owned(), "z_stream *".to_owned()),
            ("voidpc".to_owned(), "const void *".to_owned()),
            ("loop_a".to_owned(), "loop_b *".to_owned()),
            ("loop_b".to_owned(), "loop_a".to_owned()),
        ]);
        assert_eq!(
            resolve_pointer_alias_from_typedefs("z_streamp", &map),
            Some(crate::NirPointerTypeAlias {
                pointee_name: "z_stream_s".to_owned(),
                pointer_depth: 1,
            })
        );
        assert_eq!(
            resolve_pointer_alias_from_typedefs("voidpc", &map),
            Some(crate::NirPointerTypeAlias {
                pointee_name: "void".to_owned(),
                pointer_depth: 1,
            })
        );
        assert!(resolve_pointer_alias_from_typedefs("Bytef", &map).is_none());
        assert!(resolve_pointer_alias_from_typedefs("loop_a", &map).is_none());
    }

    #[test]
    fn legacy_typedef_collection_filters_anonymous_and_conflicts() {
        let record = |dataset: &str, name: &str, underlying: &str, size: u64| {
            serde_json::json!({
                "schema_version": 1,
                "dataset": dataset,
                "type_id": format!("type:test:1:linux-x86_64:typedef:{name}"),
                "library": {"name": "test", "version": "1", "license": "MIT"},
                "kind": "typedef",
                "qualified_name": name,
                "layout": {"size": size, "alignment": size, "alignment_source": "inferred"},
                "fields": [],
                "enumerators": [],
                "underlying_type": underlying,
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
            .to_string()
        };
        let pack = pack_with(
            &[
                format!(
                    "type:test:1:linux-x86_64:typedef:uLong|{}",
                    record("O2", "uLong", "long unsigned int", 8)
                ),
                format!(
                    "type:test:1:linux-x86_64:typedef:uLong|{}",
                    record("Os", "uLong", "long unsigned int", 8)
                ),
                format!(
                    "type:test:1:linux-x86_64:typedef:conflict|{}",
                    record("O2", "conflict", "int", 4)
                ),
                format!(
                    "type:test:1:linux-x86_64:typedef:conflict|{}",
                    record("Os", "conflict", "long", 8)
                ),
                format!(
                    "type:test:1:linux-x86_64:typedef:anon_enum|{}",
                    record("O2", "anon_enum", "enum <anonymous>", 4)
                ),
            ],
            TYPE_FPK_KIND,
            CODEC_ZLIB,
            0,
            64 * 1024,
        );
        let db = TypeDatabase::from_bytes(pack, "types.fpk").expect("TypeDB");
        let resolved = collect_unambiguous_typedefs_from_records(db.typedefs());
        assert_eq!(
            resolved.get("uLong").map(String::as_str),
            Some("unsigned long")
        );
        assert!(!resolved.contains_key("conflict"));
        assert!(!resolved.contains_key("anon_enum"));
    }

    fn definitions(entries: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
        entries
            .iter()
            .map(|(name, underlying)| ((*name).to_owned(), (*underlying).to_owned()))
            .collect()
    }

    #[test]
    fn fkb_decisions_follow_legacy_typedef_chains() {
        // FKB has no record of `Count`, so its legacy definition leads to
        // `Base`, which FKB does decide.
        let legacy = definitions(&[("Count", "Base"), ("Base", "int")]);
        let seeds = vec!["Count".to_owned()];
        let decide_base = |decision: fn() -> TypedefDecision| {
            follow_typedef_definitions(legacy.clone(), &seeds, move |name| match name {
                "Base" => decision(),
                _ => TypedefDecision::Undecided,
            })
        };
        let blocked = decide_base(|| TypedefDecision::Blocked);
        assert!(!blocked.contains_key("Base"), "{blocked:?}");
        let defined = decide_base(|| TypedefDecision::Defined("long".to_owned()));
        assert_eq!(defined.get("Base").map(String::as_str), Some("long"));
    }

    #[test]
    fn function_typedef_needs_its_whole_dependency_closure() {
        let mut context = crate::NirTypeContext::default();
        apply_typedef_definitions(
            &mut context,
            definitions(&[
                ("missing_cb", "void (*)(Handle)"),
                ("Handle", "Missing *"),
                ("cyclic_cb", "void (*)(Loop)"),
                ("Loop", "Pool *"),
                ("Pool", "Loop"),
                ("array_cb", "void (*)(Values)"),
                ("Values", "int[4]"),
                ("size_cb", "void (*)(Size, Size)"),
                ("Size", "unsigned long"),
                ("nested_cb", "int (*)(size_cb)"),
            ]),
        );
        let mut accepted = context
            .database_typedefs
            .function_aliases
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>();
        accepted.sort_unstable();
        assert_eq!(accepted, ["nested_cb", "size_cb"]);
    }

    #[test]
    fn a_binary_with_debug_info_takes_no_database_typedef() {
        use fission_loader::loader::types::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

        let hints = |sections: &[&str]| {
            let mut builder =
                LoadedBinaryBuilder::new("a.out".to_string(), DataBuffer::Heap(vec![]));
            for name in sections {
                builder = builder.add_section(SectionInfo {
                    name: (*name).to_string(),
                    virtual_address: 0,
                    virtual_size: 0,
                    file_offset: 0,
                    file_size: 0,
                    is_executable: false,
                    is_readable: false,
                    is_writable: false,
                });
            }
            let binary = builder.build().expect("binary");
            let mut context = crate::NirTypeContext::default();
            add_database_typedefs(&binary, &mut context, || {
                definitions(&[("uInt", "unsigned int")])
            });
            context.database_typedefs
        };
        assert!(hints(&[".text"]).definitions.contains_key("uInt"));
        for debug in [".debug_info", "__debug_info"] {
            assert!(hints(&[".text", debug]).is_empty(), "{debug}");
        }
    }
}
