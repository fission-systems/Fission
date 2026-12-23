//! The `cpool` tag tables of the bytecode languages (JVM, Dalvik), and the one
//! lookup that answers a `cpool` operation from the loader's pool records.
//!
//! This lives in the loader, next to `PoolRecord`, because both the emulator
//! and the decompiler side consume it and the emulator must not reach the
//! decompiler side (`fission-fuzz`'s dependency-boundary test); `fission-cspec`
//! re-exports it and owns the tests that check the tables against the spec
//! source.
//!
//! A SLEIGH `cpool(ref, token, TAG)` operation names *which kind of
//! constant-pool question* it asks with `TAG`, a constant from a
//! `@define CPOOL_* "<n>:4"` macro in the language's spec source. The macros
//! are expanded by the SLEIGH compiler and the compiled `.sla` keeps only the
//! number, so the meaning has to come from here. The number spaces of the two
//! languages are unrelated (`0` is `ANEWARRAY` in JVM and `METHOD` in Dalvik).
//!
//! A tag says what its `token` operand is ([`CpoolOperand`]), and, for an
//! index, which `PoolSpace` index space and entry kinds it names, so a
//! consumer can look the token up in `LoadedBinary::pool_records` without a
//! per-language branch. It does not say what the operation's *value* is; that
//! depends on `ref` and is the resolver's business (ADR 0030, item 4).
//!
//! The tables are hand-written and are checked against the spec source by the
//! tests in `fission-cspec` (`src/cpool_tags.rs`): the set of `CPOOL_*` macros and their numbers must be exactly
//! the table's, every tag a `cpool(...)` call uses must be in it, and a call's
//! `token` argument must have the shape the table gives it. A tag with no
//! entry is *unknown* (`None`), never defaulted.

use super::types::{PoolKind, PoolRecord, PoolSpace};

/// What the `token` argument of a `cpool` call with this tag is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpoolOperand {
    /// An index into `space`; the entry it names is one of `kinds`.
    Entry {
        space: PoolSpace,
        kinds: &'static [PoolKind],
    },
    /// A JVM `newarray` element-type code (JVMS 6.5, `T_INT` = 10 ...), not a
    /// pool index.
    ArrayElementTypeCode,
    /// No token (the spec passes `0:4`): the operation asks something of the
    /// runtime object in `ref` (`arraylength`) or of the current class
    /// (`SUPER`), not of the pool.
    NoToken,
}

/// One tag of a language's `cpool` number space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpoolTag {
    /// The number the spec's `@define` gives (`"11:4"` is `11`).
    pub tag: u32,
    /// The macro name without its `CPOOL_` prefix, as the spec spells it.
    pub name: &'static str,
    pub operand: CpoolOperand,
}

const fn entry(
    tag: u32,
    name: &'static str,
    space: PoolSpace,
    kinds: &'static [PoolKind],
) -> CpoolTag {
    CpoolTag {
        tag,
        name,
        operand: CpoolOperand::Entry { space, kinds },
    }
}

const fn tag(tag: u32, name: &'static str, operand: CpoolOperand) -> CpoolTag {
    CpoolTag { tag, name, operand }
}

const JVM_POOL: PoolSpace = PoolSpace::ClassFilePool;

/// `JVM.slaspec`, `@define CPOOL_*`. Names follow the instruction that asks.
/// `LDC` is also used for `ldc_w` (the spec says so); the kinds are the
/// loadable constants of JVMS 6.5 `ldc`, `ldc2_w` the two-word ones.
static JVM_TAGS: &[CpoolTag] = &[
    entry(0, "ANEWARRAY", JVM_POOL, &[PoolKind::Class]),
    entry(1, "CHECKCAST", JVM_POOL, &[PoolKind::Class]),
    entry(2, "GETFIELD", JVM_POOL, &[PoolKind::Field]),
    entry(3, "GETSTATIC", JVM_POOL, &[PoolKind::Field]),
    entry(
        4,
        "LDC",
        JVM_POOL,
        &[
            PoolKind::Integer,
            PoolKind::Float,
            PoolKind::String,
            PoolKind::Class,
            PoolKind::MethodHandle,
            PoolKind::MethodType,
            PoolKind::Dynamic,
        ],
    ),
    entry(
        5,
        "LDC2_W",
        JVM_POOL,
        &[PoolKind::Long, PoolKind::Double, PoolKind::Dynamic],
    ),
    entry(6, "INSTANCEOF", JVM_POOL, &[PoolKind::Class]),
    entry(7, "INVOKEDYNAMIC", JVM_POOL, &[PoolKind::InvokeDynamic]),
    entry(8, "INVOKEINTERFACE", JVM_POOL, &[PoolKind::InterfaceMethod]),
    entry(
        9,
        "INVOKESPECIAL",
        JVM_POOL,
        &[PoolKind::Method, PoolKind::InterfaceMethod],
    ),
    entry(
        10,
        "INVOKESTATIC",
        JVM_POOL,
        &[PoolKind::Method, PoolKind::InterfaceMethod],
    ),
    entry(11, "INVOKEVIRTUAL", JVM_POOL, &[PoolKind::Method]),
    entry(12, "MULTIANEWARRAY", JVM_POOL, &[PoolKind::Class]),
    entry(13, "NEW", JVM_POOL, &[PoolKind::Class]),
    tag(14, "NEWARRAY", CpoolOperand::ArrayElementTypeCode),
    entry(15, "PUTSTATIC", JVM_POOL, &[PoolKind::Field]),
    entry(16, "PUTFIELD", JVM_POOL, &[PoolKind::Field]),
    tag(17, "ARRAYLENGTH", CpoolOperand::NoToken),
];

/// `Dalvik_Base.sinc`, `@define CPOOL_*`. Names follow the kind of item; the
/// instruction's index is into the DEX table of that kind.
static DALVIK_TAGS: &[CpoolTag] = &[
    entry(0, "METHOD", PoolSpace::DexMethods, &[PoolKind::Method]),
    entry(1, "FIELD", PoolSpace::DexFields, &[PoolKind::Field]),
    entry(2, "STATIC_FIELD", PoolSpace::DexFields, &[PoolKind::Field]),
    entry(
        3,
        "STATIC_METHOD",
        PoolSpace::DexMethods,
        &[PoolKind::Method],
    ),
    entry(4, "STRING", PoolSpace::DexStrings, &[PoolKind::String]),
    entry(5, "CLASSREF", PoolSpace::DexTypes, &[PoolKind::Class]),
    tag(6, "ARRAYLENGTH", CpoolOperand::NoToken),
    tag(7, "SUPER", CpoolOperand::NoToken),
    entry(8, "INSTANCEOF", PoolSpace::DexTypes, &[PoolKind::Class]),
];

/// The tag table of a SLEIGH language, by the processor field of its id
/// (`JVM:BE:32:default`, `Dalvik:LE:32:DEX_Oreo`), compared without regard to
/// case. `None` for a language that does not use `cpool`.
pub fn cpool_tags(language_id: &str) -> Option<&'static [CpoolTag]> {
    let processor = language_id.split(':').next().unwrap_or(language_id);
    if processor.eq_ignore_ascii_case("JVM") {
        Some(JVM_TAGS)
    } else if processor.eq_ignore_ascii_case("Dalvik") {
        Some(DALVIK_TAGS)
    } else {
        None
    }
}

/// What `tag` means in `language_id`'s `cpool` number space, or `None` for an
/// unknown tag or a language without one.
pub fn cpool_tag(language_id: &str, tag: u32) -> Option<&'static CpoolTag> {
    cpool_tags(language_id)?.iter().find(|t| t.tag == tag)
}

/// Why a `cpool` operation could not be answered from the pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpoolUnresolved {
    /// The language has no `cpool` tag table.
    UnknownLanguage,
    /// The tag is not in the language's table.
    UnknownTag,
    /// The tag does not name a pool entry (`arraylength`, `SUPER`, the JVM
    /// `newarray` type code): there is nothing to look up.
    NoPoolEntry,
    /// The token indexes the tag's space, but the loader has no record there.
    NoRecord,
    /// A record exists but is of a kind the tag cannot ask about.
    KindMismatch,
}

/// The answer to one `cpool(ref, token, tag)` operation (ADR 0030, items 4-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpoolOutcome<'a> {
    /// `ref` is the constant `0`, so the operation asks only about the pool
    /// entry. `handle` is the opaque, nonzero identity of `record`
    /// ([`handle_of_record`]); it is neither an address nor the entry's value.
    Entry { handle: u64, record: &'a PoolRecord },
    /// `ref` is a runtime object. Only the *declared* entry is known; what the
    /// operation yields (a dispatch target, a length, a test result) depends
    /// on the run, so no value is produced.
    RuntimeDependent { declared: &'a PoolRecord },
    /// The pool does not answer.
    Unresolved(CpoolUnresolved),
}

/// The handle of `records[index]`: its row index plus one, so it is never `0`
/// (the value the emulator used to fabricate) and matches
/// `fission_analysis_db::ConstantPoolId + 1` for the same table.
pub fn handle_of_record(index: usize) -> u64 {
    index as u64 + 1
}

/// The record a handle from [`handle_of_record`] names, or `None` for `0` and
/// an out-of-range handle.
pub fn record_of_handle(records: &[PoolRecord], handle: u64) -> Option<&PoolRecord> {
    records.get(usize::try_from(handle.checked_sub(1)?).ok()?)
}

/// Resolve one `cpool(reference, token, tag)` operation against the loader's
/// pool records. `records` must be in the loader's order (sorted by
/// `(space, token)`, as `LoadedBinary::pool_records` is). The result depends
/// only on the arguments: no clock, no address, no iteration over a hash map.
pub fn resolve_cpool<'a>(
    language_id: &str,
    records: &'a [PoolRecord],
    reference: u64,
    token: u64,
    tag: u64,
) -> CpoolOutcome<'a> {
    use CpoolOutcome::Unresolved;
    let Some(table) = cpool_tags(language_id) else {
        return Unresolved(CpoolUnresolved::UnknownLanguage);
    };
    let Some(info) = u32::try_from(tag)
        .ok()
        .and_then(|tag| table.iter().find(|t| t.tag == tag))
    else {
        return Unresolved(CpoolUnresolved::UnknownTag);
    };
    let CpoolOperand::Entry { space, kinds } = info.operand else {
        return Unresolved(CpoolUnresolved::NoPoolEntry);
    };
    let Ok(token) = u32::try_from(token) else {
        return Unresolved(CpoolUnresolved::NoRecord);
    };
    let Ok(index) = records.binary_search_by(|r| (r.space, r.token).cmp(&(space, token))) else {
        return Unresolved(CpoolUnresolved::NoRecord);
    };
    let record = &records[index];
    if !kinds.contains(&record.kind) {
        return Unresolved(CpoolUnresolved::KindMismatch);
    }
    if reference == 0 {
        CpoolOutcome::Entry {
            handle: handle_of_record(index),
            record,
        }
    } else {
        CpoolOutcome::RuntimeDependent { declared: record }
    }
}
