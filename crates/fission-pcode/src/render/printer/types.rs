//! C type spelling: binding declarations, surface type names, byte sizes,
//! `print_type` and the return-type rule.

use super::*;
use fission_midend_core::ir::StructField;
use std::borrow::Cow;

pub(crate) fn print_binding_type(binding: &NirBinding) -> String {
    c_surface_type_name(binding.surface_type_name.as_deref(), &binding.ty)
        .filter(|surface| surface_type_is_definable(surface, &binding.ty))
        .map_or_else(|| print_type(&binding.ty), Cow::into_owned)
}

pub(super) fn print_binding_declaration(binding: &NirBinding) -> String {
    let surface = c_surface_type_name(binding.surface_type_name.as_deref(), &binding.ty);
    if let Some((base, suffix)) = surface_array_declarator(surface.as_deref()) {
        return format!("{base} {}{suffix}", binding.name);
    }
    format!("{} {}", print_binding_type(binding), binding.name)
}

pub(crate) fn surface_array_declarator(surface: Option<&str>) -> Option<(&str, &str)> {
    let surface = surface?.trim();
    let open = surface.rfind('[')?;
    let suffix = surface[open..].strip_suffix(']')?;
    if suffix[1..].trim().is_empty() || surface[..open].contains('[') {
        return None;
    }
    let base = surface[..open].trim_end();
    (!base.is_empty()).then_some((base, &surface[open..]))
}

pub(crate) fn type_byte_size(ty: &NirType) -> Option<u32> {
    match ty {
        NirType::Bool => Some(1),
        NirType::Int { bits, .. } | NirType::Float { bits } if *bits > 0 && bits % 8 == 0 => {
            Some(bits / 8)
        }
        NirType::Ptr(_) => Some(8),
        NirType::Aggregate { size, .. } => Some(*size),
        NirType::Vector(shape) => Some(shape.bytes() as u32),
        NirType::Unknown => None,
        NirType::Int { .. } | NirType::Float { .. } => None,
    }
}

/// Return the byte width of a primitive pointee spelled in a surface
/// declaration. Named library types intentionally return `None`: their
/// definition may come from a header or the output's type declarations, and
/// the recovered internal type remains the authority for those accesses.
pub(super) fn surface_pointee_byte_size(declaration: &str) -> Option<u32> {
    let (base, stars) = declaration.split_once('*')?;
    if stars.contains('*') {
        return Some(8);
    }
    let base = base
        .split_whitespace()
        .filter(|word| !matches!(*word, "const" | "volatile"))
        .collect::<Vec<_>>()
        .join(" ");
    match base.as_str() {
        "char" | "signed char" | "unsigned char" | "int8_t" | "uint8_t" | "uchar" => Some(1),
        "short" | "signed short" | "signed short int" | "unsigned short" | "unsigned short int"
        | "int16_t" | "uint16_t" | "ushort" => Some(2),
        "int" | "signed" | "signed int" | "unsigned" | "unsigned int" | "int32_t" | "uint32_t"
        | "uint" => Some(4),
        "long long"
        | "signed long long"
        | "signed long long int"
        | "unsigned long long"
        | "unsigned long long int"
        | "int64_t"
        | "uint64_t"
        | "ulong" => Some(8),
        "float" => Some(4),
        "double" => Some(8),
        _ => None,
    }
}

/// The recovered type a kept `surface_type_name` would be defined from.
///
/// The type library supplies names it does not supply definitions for -- a
/// declaration reading `STARTUPINFOA *lpStartupInfo` with no struct behind it.
/// The name alone invalidates its declaration and every use of the variable
/// with it: one such name accounted for 13 of the first whole-binary compile's
/// 20 errors, most of them `arithmetic on a pointer to an incomplete type`.
///
/// Dropping every library name would fix that and cost every `HWND` and
/// `LPRECT` in the output. It is not necessary, because the emitted unit can
/// define these names itself, from the type it recovered: `typedef unsigned
/// long long HWND;`. That spelling is exact -- same width, same pointer
/// stride, same arithmetic -- so the name stays pure annotation and cannot
/// change what the code does, which is the property a rebuild needs.
///
/// This returns the type the definition would be written from: the surface's
/// trailing stars peeled off `ty`, since those stars belong to the variable
/// and not to the name.
pub(crate) fn surface_type_definition_source<'a>(
    surface: &str,
    ty: &'a NirType,
) -> Option<&'a NirType> {
    let stars = surface.chars().filter(|c| *c == '*').count();
    let mut core = ty;
    for _ in 0..stars {
        // `ty` does not always model every level the surface spells. Where it
        // stops, it is describing what the name stands for rather than the
        // variable, so that is the definition source and peeling ends.
        let NirType::Ptr(pointee) = core else {
            break;
        };
        core = pointee;
    }
    Some(core)
}

/// Whether a `surface_type_name` can carry a declaration in emitted C.
pub(super) fn surface_type_is_definable(surface: &str, ty: &NirType) -> bool {
    let base = surface
        .trim_end_matches(|c: char| c == '*' || c.is_whitespace())
        .trim();
    base.is_empty()
        || is_self_describing_c_type(base)
        || surface_type_definition_source(surface, ty).is_some()
}

/// Whether every word of `base` is a type C itself provides or one the output
/// declares ([`OUTPUT_TYPE_DECLARATIONS`]).
pub(super) fn is_self_describing_c_type(base: &str) -> bool {
    is_aggregate_type_name(base)
        || base.split_whitespace().all(|word| {
            matches!(word, "const" | "volatile")
                || C_TYPE_KEYWORDS.contains(&word)
                || is_output_declared_type(word)
        })
}

/// A type spelling for a value of recovered type `ty`, as the C output can
/// carry it.
///
/// The output defines each name a spelling keeps from the type it recovered
/// (`typedef <definition> <name>;`, see [`surface_type_definition_source`]),
/// which only works for a name nothing else defines. A name the C
/// implementation provides ([`is_implementation_type_name`]) is defined by
/// the headers the output includes as well, with the platform's type, and
/// the two definitions conflict. For one of those the spelling carries the
/// definition in place of the name: `const wchar_t *` over a recovered
/// `uchar *` becomes `const uchar *`, the type the typedef would have
/// given it. An array of one has no definition to put there and is `None`,
/// declared from its recovered type.
pub(crate) fn c_surface_type_name<'a>(
    surface: Option<&'a str>,
    ty: &NirType,
) -> Option<Cow<'a, str>> {
    let surface = surface?;
    let declared = surface_array_declarator(Some(surface)).map_or(surface, |(base, _)| base);
    let Some(name) =
        surface_type_alias_name(declared).filter(|name| is_implementation_type_name(name))
    else {
        return Some(Cow::Borrowed(surface));
    };
    if declared != surface {
        return None;
    }
    let source = surface_type_definition_source(surface, ty)?;
    let definition = print_type(source);
    let mut range = None;
    crate::render::visit_c_identifiers(surface, |start, end, word| {
        if word == name && range.is_none() {
            range = Some((start, end));
        }
    });
    let (start, end) = range?;
    let (qualifiers, rest) = (&surface[..start], &surface[end..]);
    // A qualifier before the name qualifies the type the name stands for. For
    // a pointer that is the pointer itself: `const __caddr_t` over `char *`
    // is `char * const`, where `const char *` would make the characters
    // read-only instead.
    if matches!(source, NirType::Ptr(_)) && !qualifiers.trim().is_empty() {
        return Some(Cow::Owned(format!(
            "{definition} {}{rest}",
            qualifiers.trim()
        )));
    }
    Some(Cow::Owned(format!("{qualifiers}{definition}{rest}")))
}

/// Whether the C implementation provides the type name `name` (#2781).
///
/// That is a name with two leading underscores, the spelling C library
/// headers give their own types (`__off_t`, `__pid_t`, `__gnuc_va_list`) and
/// one C reserves to them (C11 7.1.3), or one of the platform-sized standard
/// types in [`STANDARD_HEADER_TYPE_NAMES`]. C's own type words stay with the
/// output.
///
/// A single leading underscore does not count: the output includes no header
/// that defines such a name, and debug information spells many types that way
/// (`_GUID`).
pub(crate) fn is_implementation_type_name(name: &str) -> bool {
    STANDARD_HEADER_TYPE_NAMES.contains(&name)
        || (name.starts_with("__") && !C_TYPE_KEYWORDS.contains(&name))
}

/// The types C17's `<stddef.h>`, `<stdint.h>` and `<stdio.h>` define whose
/// width or signedness the platform chooses (`wchar_t` is 2 bytes on Windows
/// and unsigned on Arm), so a recovered type cannot stand for them.
///
/// A surface spelling of one carries its definition instead
/// ([`c_surface_type_name`]). The same name in a platform prototype, an
/// `extern` from a signature, means the platform's type, so there the output
/// includes the header instead ([`OUTPUT_TYPE_DECLARATIONS`]; `fpos_t`'s
/// `<stdio.h>` only in a function's own output, see `type_prelude`), as it
/// does for `FILE` and `size_t`.
const STANDARD_HEADER_TYPE_NAMES: &[&str] = &[
    "wchar_t",
    "max_align_t",
    "fpos_t",
    "int_least8_t",
    "int_least16_t",
    "int_least32_t",
    "int_least64_t",
    "uint_least8_t",
    "uint_least16_t",
    "uint_least32_t",
    "uint_least64_t",
    "int_fast8_t",
    "int_fast16_t",
    "int_fast32_t",
    "int_fast64_t",
    "uint_fast8_t",
    "uint_fast16_t",
    "uint_fast32_t",
    "uint_fast64_t",
    "intmax_t",
    "uintmax_t",
];

/// Extract the identifier of a user-defined surface type after its C
/// qualifiers. `surface_type_name` is a declaration spelling, so a debug
/// parameter may legitimately arrive as `const tm *`; the old declaration
/// collector treated `const tm` as one non-identifier token and omitted the
/// typedef that makes the recovered name compile.
pub(crate) fn surface_type_alias_name(surface: &str) -> Option<&str> {
    let base = surface
        .trim_end_matches(|c: char| c == '*' || c.is_whitespace())
        .trim();
    let mut alias = None;
    for word in base.split_whitespace() {
        if matches!(word, "const" | "volatile" | "restrict") {
            continue;
        }
        if alias.is_some() {
            return None;
        }
        alias = Some(word);
    }
    alias.filter(|name| crate::render::globals::is_c_identifier(name))
}

/// The words C itself spells types with, plus the GNU 128-bit integer.
pub(crate) const C_TYPE_KEYWORDS: &[&str] = &[
    "void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "_Bool",
    "__int128",
];

/// How the output declares a type name C does not define.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputTypeDeclaration {
    /// `typedef <definition> <name>;`
    Typedef(&'static str),
    /// `#include <header>`: a standard header that defines the name.
    Header(&'static str),
}

/// The type names the output can use that C does not define, and how the
/// output declares each.
///
/// [`print_type`] spells unsigned integers and unknown values the way
/// Ghidra's type model does (`uchar`, `ushort`, `uint`, `bool`, `undefined`),
/// a size-only aggregate of 1, 2, 4 or 8 bytes is `undefined1`..`undefined8`,
/// and debug information and signatures keep standard names (`size_t`,
/// `uint8_t`). A text that uses one of these names has to declare it. Every
/// function's output declares the ones its own text uses (`type_prelude` in
/// `render/layered`), and `decomp --project` covers all of them in its one
/// prelude.
pub const OUTPUT_TYPE_DECLARATIONS: &[(&str, OutputTypeDeclaration)] = {
    use OutputTypeDeclaration::{Header, Typedef};
    &[
        ("bool", Header("stdbool.h")),
        ("size_t", Header("stddef.h")),
        ("ptrdiff_t", Header("stddef.h")),
        ("int8_t", Header("stdint.h")),
        ("int16_t", Header("stdint.h")),
        ("int32_t", Header("stdint.h")),
        ("int64_t", Header("stdint.h")),
        ("uint8_t", Header("stdint.h")),
        ("uint16_t", Header("stdint.h")),
        ("uint32_t", Header("stdint.h")),
        ("uint64_t", Header("stdint.h")),
        ("intptr_t", Header("stdint.h")),
        ("uintptr_t", Header("stdint.h")),
        ("wchar_t", Header("stddef.h")),
        ("max_align_t", Header("stddef.h")),
        ("int_least8_t", Header("stdint.h")),
        ("int_least16_t", Header("stdint.h")),
        ("int_least32_t", Header("stdint.h")),
        ("int_least64_t", Header("stdint.h")),
        ("uint_least8_t", Header("stdint.h")),
        ("uint_least16_t", Header("stdint.h")),
        ("uint_least32_t", Header("stdint.h")),
        ("uint_least64_t", Header("stdint.h")),
        ("int_fast8_t", Header("stdint.h")),
        ("int_fast16_t", Header("stdint.h")),
        ("int_fast32_t", Header("stdint.h")),
        ("int_fast64_t", Header("stdint.h")),
        ("uint_fast8_t", Header("stdint.h")),
        ("uint_fast16_t", Header("stdint.h")),
        ("uint_fast32_t", Header("stdint.h")),
        ("uint_fast64_t", Header("stdint.h")),
        ("intmax_t", Header("stdint.h")),
        ("uintmax_t", Header("stdint.h")),
        ("undefined", Typedef("unsigned char")),
        ("undefined1", Typedef("unsigned char")),
        ("undefined2", Typedef("unsigned short")),
        ("undefined4", Typedef("unsigned int")),
        ("undefined8", Typedef("unsigned long long")),
        ("uchar", Typedef("unsigned char")),
        ("ushort", Typedef("unsigned short")),
        ("uint", Typedef("unsigned int")),
        ("ulong", Typedef("unsigned long")),
        ("int128", Typedef("__int128")),
    ]
};

/// The C line that declares `name` the way `declaration` says.
pub fn output_type_declaration_line(name: &str, declaration: OutputTypeDeclaration) -> String {
    match declaration {
        OutputTypeDeclaration::Typedef(definition) => format!("typedef {definition} {name};"),
        OutputTypeDeclaration::Header(header) => format!("#include <{header}>"),
    }
}

/// Whether `name` is one of [`OUTPUT_TYPE_DECLARATIONS`].
pub(crate) fn is_output_declared_type(name: &str) -> bool {
    OUTPUT_TYPE_DECLARATIONS
        .iter()
        .any(|(declared, _)| *declared == name)
}

/// A function's return type, which unlike a value's cannot be left open.
///
/// `print_type` renders `NirType::Unknown` as `undefined`, which is not a C
/// type and states no width. On a *value* that is at worst uninformative; in a
/// signature it decides what every caller does with the result. The
/// benchmark's uniform recompilation fixup resolves `undefined` to `unsigned
/// char`, so a function whose return we could not determine returns one byte
/// and every call site truncates.
///
/// Word width instead. It is the same answer `opaque_pcodeop_return_type_name`
/// already gives for the same question one layer down, and it is never
/// narrower than the value a caller reads.
pub(super) fn print_return_type(ty: &NirType) -> String {
    match ty {
        NirType::Unknown => "unsigned long long".to_string(),
        _ => print_type(ty),
    }
}

pub(crate) fn print_type(ty: &NirType) -> String {
    match ty {
        NirType::Unknown => "undefined".to_string(),
        NirType::Bool => "bool".to_string(),
        NirType::Int { bits, signed } => match (*bits, *signed) {
            (8, false) => "uchar".to_string(),
            (8, true) => "char".to_string(),
            (16, false) => "ushort".to_string(),
            (16, true) => "short".to_string(),
            (32, false) => "uint".to_string(),
            (32, true) => "int".to_string(),
            (64, false) => "unsigned long long".to_string(),
            (64, true) => "long long".to_string(),
            (128, false) => "unsigned __int128".to_string(),
            (128, true) => "__int128".to_string(),
            _ => format!("int{}", bits),
        },
        NirType::Ptr(inner) if matches!(inner.as_ref(), NirType::Unknown) => "void *".to_string(),
        NirType::Ptr(inner) => format!("{} *", print_type(inner)),
        NirType::Aggregate { size, fields } if fields.is_empty() => {
            aggregate_type_name(*size, false)
        }
        NirType::Aggregate { size, fields } => {
            aggregate_variant_type_name(*size, aggregate_variant_of(*size, fields))
        }
        NirType::Vector(shape) => {
            use fission_midend_core::vector::LaneType;
            // Integer lanes carry raw bits; signed interpretations belong to
            // the operation (not the storage declaration).
            let lane = match shape.lane() {
                LaneType::I8 => "unsigned char",
                LaneType::I16 => "unsigned short",
                LaneType::I32 => "unsigned int",
                LaneType::I64 => "unsigned long long",
                LaneType::F32 => "float",
                LaneType::F64 => "double",
            };
            format!("{lane} __attribute__((vector_size({})))", shape.bytes())
        }
        NirType::Float { bits } => match *bits {
            32 => "float".to_string(),
            64 => "double".to_string(),
            80 => "long double".to_string(),
            _ => format!("float{}", bits),
        },
    }
}

/// The C spelling of a recovered aggregate of `size` bytes.
///
/// What it says is what was recovered, and nothing more:
/// - `struct sN` when field accesses were recovered: a record of `size`
///   bytes whose members are named by their byte offset (`field_8`), since no
///   source name is known. The `struct` keyword puts the name in C's tag
///   namespace, so it can never collide with a variable or parameter that
///   happens to be called `s16`.
/// - `undefinedN` when only the size is known: `size` bytes of unknown type,
///   the same spelling the printer already uses for `undefined1`..`undefined8`.
///
/// Deterministic by construction: it depends on the size and on whether
/// fields exist, never on traversal order, host or run.
pub fn aggregate_type_name(size: u32, has_fields: bool) -> String {
    if has_fields {
        format!("struct s{size}")
    } else {
        format!("undefined{size}")
    }
}

/// Identity of a recovered field set: what distinguishes two layouts that
/// share a byte size. Sorted by offset, so the order a reference lists its
/// fields in does not matter.
pub(crate) type AggregateShapeKey = Vec<(u32, String, String)>;

pub(crate) fn aggregate_shape_key(fields: &[StructField]) -> AggregateShapeKey {
    let mut key: AggregateShapeKey = fields
        .iter()
        .map(|f| (f.offset, f.name.clone(), format!("{:?}", f.ty)))
        .collect();
    key.sort();
    key
}

/// `variant` 0 is the plain `struct sN`; a later one is `struct sN_variant_K`
/// (K = variant + 1), the spelling the project assembly already uses for
/// same-sized layouts of different functions.
pub(crate) fn aggregate_variant_type_name(size: u32, variant: u32) -> String {
    if variant == 0 {
        aggregate_type_name(size, true)
    } else {
        format!("struct s{size}_variant_{}", variant + 1)
    }
}

pub(crate) type AggregateVariantTable = std::collections::BTreeMap<(u32, AggregateShapeKey), u32>;

thread_local! {
    static AGGREGATE_VARIANTS: RefCell<Option<AggregateVariantTable>> =
        const { RefCell::new(None) };
}

/// While alive, same-sized layouts of one function that cannot share a
/// definition print under distinct names (see `layered`'s clustering).
///
/// Functions that report type names beside the printed code take a reference
/// to one, so their callers have to have entered a scope first. That is a
/// convention checked by the signature, not a proof: `enter` is crate-visible
/// and can be called with any table.
pub(crate) struct AggregateVariantScope(Option<AggregateVariantTable>);

impl AggregateVariantScope {
    pub(crate) fn enter(table: AggregateVariantTable) -> Self {
        Self(AGGREGATE_VARIANTS.with(|slot| slot.borrow_mut().replace(table)))
    }
}

impl Drop for AggregateVariantScope {
    fn drop(&mut self) {
        let previous = self.0.take();
        AGGREGATE_VARIANTS.with(|slot| *slot.borrow_mut() = previous);
    }
}

pub(crate) fn aggregate_variant_of(size: u32, fields: &[StructField]) -> u32 {
    AGGREGATE_VARIANTS.with(|slot| {
        slot.borrow().as_ref().map_or(0, |table| {
            table
                .get(&(size, aggregate_shape_key(fields)))
                .copied()
                .unwrap_or(0)
        })
    })
}

/// Whether `name` is a spelling [`aggregate_type_name`] produces, with or
/// without the `struct` keyword (`struct s16`, `s16`, `undefined24`).
pub fn is_aggregate_type_name(name: &str) -> bool {
    let name = name.trim();
    let name = name.strip_prefix("struct ").map_or(name, str::trim_start);
    let digits = name
        .strip_prefix("undefined")
        .or_else(|| name.strip_prefix('s'));
    digits.is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod implementation_type_name_tests {
    use super::*;

    #[test]
    fn library_and_standard_header_types_are_the_implementations() {
        for name in ["__off_t", "__pid_t", "__gnuc_va_list", "__int64"] {
            assert!(is_implementation_type_name(name), "{name}");
        }
        for name in ["wchar_t", "fpos_t", "int_fast16_t", "uintmax_t"] {
            assert!(is_implementation_type_name(name), "{name}");
        }
        // A prototype that spells one gets it from its header.
        assert_eq!(
            OUTPUT_TYPE_DECLARATIONS
                .iter()
                .find(|(name, _)| *name == "wchar_t")
                .map(|(_, declaration)| *declaration),
            Some(OutputTypeDeclaration::Header("stddef.h"))
        );
        // C's own words, the output's own declarations, and names no header
        // the output includes defines stay with the output.
        for name in [
            "__int128", "_Bool", "size_t", "uint8_t", "bool", "uint", "FILE", "_GUID", "HWND",
        ] {
            assert!(!is_implementation_type_name(name), "{name}");
        }
    }

    #[test]
    fn a_surface_naming_an_implementation_type_carries_its_definition() {
        let int = |bits, signed| NirType::Int { bits, signed };
        let ptr = |ty| NirType::Ptr(Box::new(ty));
        let carried = |surface, ty: &NirType| c_surface_type_name(Some(surface), ty);
        // What `typedef <definition> <name>;` would have made of it.
        assert_eq!(
            carried("__off_t", &int(64, true)).as_deref(),
            Some("long long")
        );
        assert_eq!(
            carried("const __pid_t *", &ptr(int(32, true))).as_deref(),
            Some("const int *")
        );
        // The spelling's stars stay even where the recovered type has none.
        assert_eq!(
            carried("wchar_t*", &int(32, false)).as_deref(),
            Some("uint*")
        );
        // A qualifier stays on the level it qualified: the name stood for a
        // pointer, so `const` was on the pointer, not on what it points to.
        let caddr = ptr(int(8, true));
        assert_eq!(
            carried("const __caddr_t", &caddr).as_deref(),
            Some("char * const")
        );
        assert_eq!(
            carried("volatile __caddr_t *", &ptr(caddr.clone())).as_deref(),
            Some("char * volatile *")
        );
        assert_eq!(
            carried("__caddr_t const", &caddr).as_deref(),
            Some("char * const")
        );
        // An array element has no definition source.
        assert_eq!(carried("wchar_t[16]", &int(8, false)), None);
        // Everything else is carried as it is, one-word tags included.
        for surface in ["const tm *", "HWND", "size_t", "struct __locale_struct *"] {
            assert_eq!(carried(surface, &int(32, true)).as_deref(), Some(surface));
        }
        assert_eq!(c_surface_type_name(None, &int(32, true)), None);
    }
}

#[cfg(test)]
mod explicit_vector_type_tests {
    use super::*;
    use fission_midend_core::vector::{LaneType, VectorType};

    #[test]
    fn vector_lane_shape_is_not_an_opaque_scalar_width() {
        let float = NirType::Vector(VectorType::new(LaneType::F32, 8).unwrap());
        let int = NirType::Vector(VectorType::new(LaneType::I32, 8).unwrap());
        assert_eq!(type_byte_size(&float), Some(32));
        assert_eq!(type_byte_size(&int), Some(32));
        assert_eq!(print_type(&float), "float __attribute__((vector_size(32)))");
        assert_eq!(
            print_type(&int),
            "unsigned int __attribute__((vector_size(32)))"
        );
        assert_ne!(float, int);
    }
}
