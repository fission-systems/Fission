//! C struct layout resolution and aggregate typedef rendering.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CTypeLayout {
    pub(super) size: u32,
    pub(super) align: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TargetCLayout {
    pointer_size: u32,
    scalar_64_align: u32,
    /// x87 80-bit `long double` as the target's C compiler lays it out, when
    /// the target has one: 16 bytes aligned to 16 on x86-64 SysV, 12 bytes
    /// aligned to 4 on i386.
    long_double: Option<CTypeLayout>,
}

impl TargetCLayout {
    pub(super) fn for_pointer_size(pointer_size: u32) -> Self {
        let ptr = if pointer_size == 4 { 4 } else { 8 };
        // Keep 8-byte scalars at 8-byte alignment conservatively so 4-mod-8
        // placements on 32-bit targets get explicit packed protection across
        // both SysV i386 (align 4) and ARM32/Win32/LP64 (align 8).
        Self {
            pointer_size: ptr,
            scalar_64_align: 8,
            long_double: Some(if ptr == 4 {
                CTypeLayout { size: 12, align: 4 }
            } else {
                CTypeLayout {
                    size: 16,
                    align: 16,
                }
            }),
        }
    }

    pub(super) fn from_options(options: &MlilPreviewOptions) -> Self {
        Self::for_pointer_size(options.pointer_size)
    }
}

pub(super) struct ResolvedField {
    pub(super) offset: u32,
    pub(super) name: String,
    pub(super) c_type: String,
    layout: CTypeLayout,
    pub(super) is_byte_array: bool,
}

pub(super) fn align_up(value: u32, align: u32) -> Option<u32> {
    if align <= 1 {
        return Some(value);
    }
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

pub(super) fn c_member_type_and_layout(
    ty: &NirType,
    inferred_unknown_width: u32,
    abi: TargetCLayout,
    known_agg_layouts: &HashMap<(u32, u32), EmittedAggregate>,
) -> Option<(String, CTypeLayout, bool)> {
    match ty {
        NirType::Bool => Some(("bool".to_string(), CTypeLayout { size: 1, align: 1 }, false)),
        NirType::Int { bits, signed } => match (*bits, *signed) {
            (8, false) => Some((
                "uchar".to_string(),
                CTypeLayout { size: 1, align: 1 },
                false,
            )),
            (8, true) => Some(("char".to_string(), CTypeLayout { size: 1, align: 1 }, false)),
            (16, false) => Some((
                "ushort".to_string(),
                CTypeLayout { size: 2, align: 2 },
                false,
            )),
            (16, true) => Some((
                "short".to_string(),
                CTypeLayout { size: 2, align: 2 },
                false,
            )),
            (32, false) => Some(("uint".to_string(), CTypeLayout { size: 4, align: 4 }, false)),
            (32, true) => Some(("int".to_string(), CTypeLayout { size: 4, align: 4 }, false)),
            (64, false) => Some((
                "unsigned long long".to_string(),
                CTypeLayout {
                    size: 8,
                    align: abi.scalar_64_align,
                },
                false,
            )),
            (64, true) => Some((
                "long long".to_string(),
                CTypeLayout {
                    size: 8,
                    align: abi.scalar_64_align,
                },
                false,
            )),
            (128, false) if abi.pointer_size == 8 => Some((
                "unsigned __int128".to_string(),
                CTypeLayout {
                    size: 16,
                    align: 16,
                },
                false,
            )),
            (128, true) if abi.pointer_size == 8 => Some((
                "__int128".to_string(),
                CTypeLayout {
                    size: 16,
                    align: 16,
                },
                false,
            )),
            (bits, _) if bits > 0 && bits % 8 == 0 => Some((
                "unsigned char".to_string(),
                CTypeLayout {
                    size: bits / 8,
                    align: 1,
                },
                true,
            )),
            _ => None,
        },
        NirType::Float { bits } => match *bits {
            32 => Some((
                "float".to_string(),
                CTypeLayout { size: 4, align: 4 },
                false,
            )),
            64 => Some((
                "double".to_string(),
                CTypeLayout {
                    size: 8,
                    align: abi.scalar_64_align,
                },
                false,
            )),
            // An x87 80-bit value is the target's `long double`, so reading the
            // member as a scalar (`return s->value;`) compiles. Its size and
            // alignment vary by ABI; when the recovered extent cannot hold the
            // ABI's `long double`, keep the storage extent as bytes instead.
            80 if abi
                .long_double
                .is_some_and(|ld| inferred_unknown_width >= ld.size) =>
            {
                abi.long_double
                    .map(|ld| ("long double".to_string(), ld, false))
            }
            bits if bits > 0 && bits % 8 == 0 => Some((
                "unsigned char".to_string(),
                CTypeLayout {
                    size: bits / 8,
                    align: 1,
                },
                true,
            )),
            _ => None,
        },
        NirType::Ptr(_) => Some((
            print_type(ty),
            CTypeLayout {
                size: abi.pointer_size,
                align: abi.pointer_size,
            },
            false,
        )),
        NirType::Aggregate {
            size,
            fields: agg_fields,
        } if *size > 0 => {
            let variant = aggregate_variant_of(*size, agg_fields);
            let known = known_agg_layouts.get(&(*size, variant)).copied();
            let layout = known.map_or(
                CTypeLayout {
                    size: *size,
                    align: 1,
                },
                |emitted| emitted.layout,
            );
            let named = known.map_or_else(|| !agg_fields.is_empty(), |emitted| emitted.named);
            let name = if named {
                aggregate_variant_type_name(*size, variant)
            } else {
                aggregate_type_name(*size, false)
            };
            Some((name, layout, false))
        }
        NirType::Unknown => match inferred_unknown_width {
            1 => Some((
                "undefined1".to_string(),
                CTypeLayout { size: 1, align: 1 },
                false,
            )),
            2 => Some((
                "undefined2".to_string(),
                CTypeLayout { size: 2, align: 2 },
                false,
            )),
            4 => Some((
                "undefined4".to_string(),
                CTypeLayout { size: 4, align: 4 },
                false,
            )),
            8 => Some((
                "undefined8".to_string(),
                CTypeLayout {
                    size: 8,
                    align: abi.scalar_64_align,
                },
                false,
            )),
            // Widths the output declares no integer for keep the `undefinedN`
            // spelling: a byte array would not convert to a scalar.
            n if n > 0 => Some((
                format!("undefined{n}"),
                CTypeLayout { size: n, align: 1 },
                false,
            )),
            _ => None,
        },
        _ => None,
    }
}

/// Whether a member of `field_ty` would make `struct s{size}` contain itself.
///
/// Aggregates are named by their byte size, so a field whose own type is an
/// aggregate of the same size is spelled with the name of the struct being
/// defined -- `struct s16 { struct s16 field_0; }`. That type has
/// no finite size and no compiler accepts it, which takes the whole
/// translation unit with it.
pub(super) fn field_would_be_self_referential(size: u32, field_ty: &NirType) -> bool {
    matches!(field_ty, NirType::Aggregate { size: inner, .. } if *inner == size)
}

pub(super) fn sanitize_member_name(raw: &str, offset: u32, used: &mut HashSet<String>) -> String {
    let base = if !raw.is_empty()
        && raw.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && raw
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        raw.to_string()
    } else {
        format!("field_{offset:x}")
    };
    let candidate = if used.contains(&base) {
        format!("{base}_{offset:x}")
    } else {
        base
    };
    let mut unique = candidate.clone();
    let mut suffix = 2u32;
    while used.contains(&unique) {
        unique = format!("{candidate}_{suffix}");
        suffix = suffix.saturating_add(1);
    }
    used.insert(unique.clone());
    unique
}

/// Names for the padding a view of an aggregate adds. Every view of an
/// overlap union is an anonymous struct, whose members share one scope, so the
/// views get different prefixes; a name a recovered field already holds is
/// never reused, and the recovered field keeps its own name.
pub(super) struct PadNamer {
    taken: HashSet<String>,
    prefix: String,
}

impl PadNamer {
    fn new(taken: &HashSet<String>, prefix: impl Into<String>) -> Self {
        Self {
            taken: taken.clone(),
            prefix: prefix.into(),
        }
    }

    fn pad(&mut self, cursor: u32) -> String {
        unique_synthetic_name(&format!("{}{cursor}", self.prefix), &mut self.taken)
    }
}

pub(super) fn unique_synthetic_name(base: &str, taken: &mut HashSet<String>) -> String {
    let mut name = base.to_string();
    let mut suffix = 2u32;
    while taken.contains(&name) {
        name = format!("{base}_{suffix}");
        suffix = suffix.saturating_add(1);
    }
    taken.insert(name.clone());
    name
}

pub(super) fn format_member_decl(member: &ResolvedField, indent: &str) -> String {
    if member.is_byte_array {
        format!(
            "{indent}unsigned char {}[{}];\n",
            member.name, member.layout.size
        )
    } else {
        format!("{indent}{} {};\n", member.c_type, member.name)
    }
}

pub(super) fn try_natural_struct_layout(
    members: &[&ResolvedField],
    total_size: u32,
    pad_to_total_size: bool,
    indent: &str,
    pads: &mut PadNamer,
) -> Option<(String, CTypeLayout)> {
    let mut body = String::new();
    let mut cursor = 0u32;
    let mut max_align = 1u32;
    for member in members {
        if member.offset < cursor {
            return None;
        }
        if member.offset > cursor {
            let gap = member.offset - cursor;
            let pad = pads.pad(cursor);
            body.push_str(&format!("{indent}unsigned char {pad}[{gap}];\n"));
            cursor = member.offset;
        }
        let placed = align_up(cursor, member.layout.align)?;
        if placed != member.offset {
            return None;
        }
        max_align = max_align.max(member.layout.align);
        body.push_str(&format_member_decl(member, indent));
        cursor = member.offset.checked_add(member.layout.size)?;
    }
    if pad_to_total_size && cursor < total_size {
        let pad = pads.pad(cursor);
        body.push_str(&format!(
            "{indent}unsigned char {pad}[{}];\n",
            total_size - cursor
        ));
        cursor = total_size;
    }
    let aligned_end = align_up(cursor, max_align)?;
    if pad_to_total_size {
        if aligned_end != total_size {
            return None;
        }
    } else if aligned_end > total_size || total_size % max_align != 0 {
        return None;
    }
    Some((
        body,
        CTypeLayout {
            size: aligned_end,
            align: max_align,
        },
    ))
}

pub(super) fn render_packed_struct_body(
    members: &[&ResolvedField],
    pad_to_total_size: Option<u32>,
    indent: &str,
    pads: &mut PadNamer,
) -> String {
    let mut body = String::new();
    let mut cursor = 0u32;
    for member in members {
        if member.offset > cursor {
            let pad = pads.pad(cursor);
            body.push_str(&format!(
                "{indent}unsigned char {pad}[{}];\n",
                member.offset - cursor
            ));
            cursor = member.offset;
        }
        body.push_str(&format_member_decl(member, indent));
        cursor = cursor.max(member.offset.saturating_add(member.layout.size));
    }
    if let Some(total_size) = pad_to_total_size
        && cursor < total_size
    {
        let pad = pads.pad(cursor);
        body.push_str(&format!(
            "{indent}unsigned char {pad}[{}];\n",
            total_size - cursor
        ));
    }
    body
}

/// What a function's declarations say about an aggregate size once emitted:
/// its C layout, and whether it is `struct sN` (fields) or `undefinedN`.
#[derive(Debug, Clone, Copy)]
pub(super) struct EmittedAggregate {
    pub(super) layout: CTypeLayout,
    pub(super) named: bool,
}

/// The layout of the size-only definition [`render_size_only_aggregate`]
/// emits (or the output's type declarations supply) for `size` bytes.
pub(super) fn size_only_emitted(size: u32, abi: TargetCLayout) -> EmittedAggregate {
    let align = match size {
        1 | 2 | 4 => size,
        8 => abi.scalar_64_align,
        _ => 1,
    };
    EmittedAggregate {
        layout: CTypeLayout { size, align },
        named: false,
    }
}

/// Renders the definition of one aggregate size, preceded by the definitions
/// of every `undefinedN` its members name that nothing has defined yet.
/// `defined` holds the widths already defined in this output.
pub(super) fn render_aggregate_typedef_with_layout(
    size: u32,
    fields: &BTreeMap<u32, (String, NirType)>,
    abi: TargetCLayout,
    known_agg_layouts: &HashMap<(u32, u32), EmittedAggregate>,
    defined: &mut HashSet<u32>,
) -> (String, EmittedAggregate) {
    render_aggregate_typedef_with_variant(size, 0, fields, abi, known_agg_layouts, defined)
}

pub(super) fn render_aggregate_typedef_with_variant(
    size: u32,
    variant: u32,
    fields: &BTreeMap<u32, (String, NirType)>,
    abi: TargetCLayout,
    known_agg_layouts: &HashMap<(u32, u32), EmittedAggregate>,
    defined: &mut HashSet<u32>,
) -> (String, EmittedAggregate) {
    let mut defs = String::new();
    let (src, emitted) = render_aggregate_body_with_layout(
        size,
        variant,
        fields,
        abi,
        known_agg_layouts,
        defined,
        &mut defs,
    );
    defs.push_str(&src);
    (defs, emitted)
}

/// The members a definition of `size` bytes declares for `fields`, and the
/// ones it leaves out, each with its offset.
pub(super) fn resolve_aggregate_members(
    size: u32,
    fields: &BTreeMap<u32, (String, NirType)>,
    abi: TargetCLayout,
    known_agg_layouts: &HashMap<(u32, u32), EmittedAggregate>,
) -> (Vec<ResolvedField>, Vec<(String, u32)>, HashSet<String>) {
    let filtered: BTreeMap<u32, (String, NirType)> = fields
        .iter()
        .filter(|(_, (_, ty))| !field_would_be_self_referential(size, ty))
        .map(|(offset, member)| (*offset, member.clone()))
        .collect();
    let mut used_names = HashSet::new();
    let mut resolved = Vec::with_capacity(filtered.len());
    let mut omitted = Vec::new();
    let mut iter = filtered.iter().peekable();
    while let Some((&offset, (raw_name, ty))) = iter.next() {
        let next_offset = iter.peek().map(|&(&next_off, _)| next_off);
        let inferred_width = if offset < size {
            next_offset
                .unwrap_or(size)
                .min(size)
                .saturating_sub(offset)
                .max(1)
        } else {
            0
        };
        let fname = sanitize_member_name(raw_name, offset, &mut used_names);
        let Some((c_type, layout, is_byte_array)) =
            c_member_type_and_layout(ty, inferred_width, abi, known_agg_layouts)
        else {
            omitted.push((fname, offset));
            continue;
        };
        let fits = offset < size
            && offset
                .checked_add(layout.size)
                .is_some_and(|end| end <= size);
        if !fits {
            omitted.push((fname, offset));
            continue;
        }
        resolved.push(ResolvedField {
            offset,
            name: fname,
            c_type,
            layout,
            is_byte_array,
        });
    }

    (resolved, omitted, used_names)
}

pub(super) fn render_aggregate_body_with_layout(
    size: u32,
    variant: u32,
    fields: &BTreeMap<u32, (String, NirType)>,
    abi: TargetCLayout,
    known_agg_layouts: &HashMap<(u32, u32), EmittedAggregate>,
    defined: &mut HashSet<u32>,
    defs: &mut String,
) -> (String, EmittedAggregate) {
    let (resolved, omitted, mut used_names) =
        resolve_aggregate_members(size, fields, abi, known_agg_layouts);

    // `undefinedN` members of a width the output declares no integer for need a
    // definition of their own; each width is defined once per output.
    for field in &resolved {
        if let Some(width) = field
            .c_type
            .strip_prefix("undefined")
            .and_then(|w| w.parse::<u32>().ok())
            && defined.insert(width)
        {
            defs.push_str(&render_size_only_aggregate(width));
        }
    }

    let omitted_comment = if omitted.is_empty() {
        String::new()
    } else {
        let items = omitted
            .iter()
            .map(|(name, off)| format!("{name}@0x{off:x}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("    /* omitted out-of-bounds members: {items} */\n")
    };

    if resolved.is_empty() {
        // Nothing but the size survived (an omitted member is out of bounds,
        // so it cannot name anything in the layout either).
        let src = if defined.insert(size) {
            render_size_only_aggregate(size)
        } else {
            String::new()
        };
        return (src, size_only_emitted(size, abi));
    }

    let refs: Vec<&ResolvedField> = resolved.iter().collect();
    let has_overlap = refs
        .windows(2)
        .any(|pair| pair[0].offset + pair[0].layout.size > pair[1].offset);

    if !has_overlap {
        let mut pads = PadNamer::new(&used_names, "_pad_");
        if let Some((members, layout)) =
            try_natural_struct_layout(&refs, size, true, "    ", &mut pads)
        {
            return (
                format!(
                    "{} {{\n{omitted_comment}{members}}};\n",
                    aggregate_variant_type_name(size, variant)
                ),
                EmittedAggregate {
                    layout,
                    named: true,
                },
            );
        }
        let mut pads = PadNamer::new(&used_names, "_pad_");
        let members = render_packed_struct_body(&refs, Some(size), "    ", &mut pads);
        return (
            format!(
                "struct __attribute__((packed)) {} {{\n{omitted_comment}{members}}};\n",
                aggregate_variant_type_name(size, variant).trim_start_matches("struct ")
            ),
            EmittedAggregate {
                layout: CTypeLayout { size, align: 1 },
                named: true,
            },
        );
    }

    // Partition overlapping members greedily into non-overlapping C struct views
    // inside a size-pinned anonymous union so sizeof/offsetof match every field.
    let mut layers: Vec<(u32, Vec<&ResolvedField>)> = Vec::new();
    for field in refs {
        let field_end = field.offset + field.layout.size;
        if let Some((layer_end, layer_fields)) = layers
            .iter_mut()
            .find(|(layer_end, _)| *layer_end <= field.offset)
        {
            *layer_end = field_end;
            layer_fields.push(field);
        } else {
            layers.push((field_end, vec![field]));
        }
    }

    let mut union_members = String::new();
    let mut union_align = 1u32;
    for (layer_index, (_, layer_fields)) in layers.into_iter().enumerate() {
        let prefix = format!("_pad_{layer_index}_");
        if let Some((body, layer_layout)) = try_natural_struct_layout(
            &layer_fields,
            size,
            false,
            "            ",
            &mut PadNamer::new(&used_names, prefix.clone()),
        ) {
            union_align = union_align.max(layer_layout.align);
            union_members.push_str("        struct {\n");
            union_members.push_str(&body);
            union_members.push_str("        };\n");
        } else {
            let body = render_packed_struct_body(
                &layer_fields,
                None,
                "            ",
                &mut PadNamer::new(&used_names, prefix),
            );
            union_members.push_str("        struct __attribute__((packed)) {\n");
            union_members.push_str(&body);
            union_members.push_str("        };\n");
        }
    }
    // The storage view only pins sizeof; a recovered `_storage` member keeps
    // its name (and its use sites), so the view takes another one.
    let storage = unique_synthetic_name("_storage", &mut used_names);
    union_members.push_str(&format!("        unsigned char {storage}[{size}];\n"));

    (
        format!(
            "{} {{\n{omitted_comment}    union {{\n{union_members}    }};\n}};\n",
            aggregate_variant_type_name(size, variant)
        ),
        EmittedAggregate {
            layout: CTypeLayout {
                size,
                align: union_align,
            },
            named: true,
        },
    )
}

#[cfg(test)]
pub(super) fn render_aggregate_typedef(
    size: u32,
    fields: &BTreeMap<u32, (String, NirType)>,
) -> String {
    render_aggregate_typedef_with_layout(
        size,
        fields,
        TargetCLayout::for_pointer_size(8),
        &HashMap::new(),
        &mut HashSet::new(),
    )
    .0
}

/// The definition of `undefinedN`: `size` bytes of which nothing but the size
/// was recovered.
///
/// `undefined1`..`undefined8` are unsigned integers of that width, declared
/// with the output's other type names (`OUTPUT_TYPE_DECLARATIONS`), and a
/// scalar of the right width is all a size-only aggregate says, so they need
/// no definition here. Sixteen bytes stay a scalar bit-vector too
/// (`unsigned __int128`), which keeps integer p-code operators on them
/// well-typed; the attributes keep the byte alignment and aliasing of opaque
/// memory. Any other size is a byte buffer wrapped in a struct, so that it can
/// still be assigned and copied as one value.
pub(super) fn render_size_only_aggregate(size: u32) -> String {
    let name = aggregate_type_name(size, false);
    match size {
        1 | 2 | 4 | 8 => String::new(),
        16 => format!("typedef unsigned __int128 {name} __attribute__((aligned(1), may_alias));\n"),
        _ => format!(
            "typedef struct {name} {{ unsigned char bytes[{}]; }} {name};\n",
            size.max(1)
        ),
    }
}

/// `typedef struct sN undefinedN;` when a whole-object copy names a size the
/// function also recovered fields for.
///
/// A copy carries only its size, so it is spelled `*(undefinedN *)`. Here
/// that size is the same object as `struct sN`, as it always was when both
/// were one size-named type; the alias keeps them one type. Widths 1, 2, 4
/// and 8 already name integers (`OUTPUT_TYPE_DECLARATIONS`) and cannot be
/// redefined.
pub(super) fn render_copied_aggregate_alias(size: u32, layout: &AggregateLayout) -> String {
    if !layout.copied || layout.fields.is_empty() || matches!(size, 1 | 2 | 4 | 8) {
        return String::new();
    }
    format!(
        "typedef {} {};\n",
        aggregate_type_name(size, true),
        aggregate_type_name(size, false)
    )
}
