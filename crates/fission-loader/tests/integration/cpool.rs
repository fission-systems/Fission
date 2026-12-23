//! `resolve_cpool`: what a `cpool(ref, token, tag)` operation resolves to
//! against the loader's pool records (ADR 0030, items 4 and 5). Synthetic
//! records; the real class-file and DEX pools are exercised by the emulator's
//! `cpool_handle` tests.

use fission_loader::loader::cpool::*;
use fission_loader::loader::{PoolKind, PoolRecord, PoolSpace};

fn rec(space: PoolSpace, token: u32, kind: PoolKind) -> PoolRecord {
    PoolRecord {
        space,
        token,
        kind,
        owner: None,
        name: Some(format!("e{token}")),
        descriptor: None,
        value: None,
    }
}

/// Sorted like `LoadedBinary::pool_records`.
fn jvm_pool() -> Vec<PoolRecord> {
    vec![
        rec(PoolSpace::ClassFilePool, 2, PoolKind::Method),
        rec(PoolSpace::ClassFilePool, 3, PoolKind::Class),
        rec(PoolSpace::ClassFilePool, 7, PoolKind::Field),
    ]
}

const JVM: &str = "JVM:BE:32:default";
const DALVIK: &str = "Dalvik:LE:32:DEX_Oreo";

#[test]
fn constant_reference_resolves_to_the_declared_entry() {
    let pool = jvm_pool();
    // INVOKEVIRTUAL (11) of #2 is the first row, CHECKCAST (1) of #3 the second.
    let CpoolOutcome::Entry { handle, record } = resolve_cpool(JVM, &pool, 0, 2, 11) else {
        panic!("expected an entry");
    };
    assert_eq!((handle, record.token), (1, 2));
    let CpoolOutcome::Entry { handle, record } = resolve_cpool(JVM, &pool, 0, 3, 1) else {
        panic!("expected an entry");
    };
    assert_eq!((handle, record.token), (2, 3));
    assert!(std::ptr::eq(
        record_of_handle(&pool, handle).unwrap(),
        record
    ));
}

#[test]
fn handles_are_nonzero_and_round_trip() {
    let pool = jvm_pool();
    assert_eq!(handle_of_record(0), 1);
    assert!(record_of_handle(&pool, 0).is_none());
    assert!(record_of_handle(&pool, 4).is_none());
    for (i, r) in pool.iter().enumerate() {
        assert_eq!(record_of_handle(&pool, handle_of_record(i)), Some(r));
    }
    assert!(record_of_handle(&pool, u64::MAX).is_none());
}

#[test]
fn runtime_reference_keeps_only_the_declared_entry() {
    let pool = jvm_pool();
    // `invokevirtual #2` on an object: the target depends on the object.
    let out = resolve_cpool(JVM, &pool, 0x1000, 2, 11);
    assert!(matches!(out, CpoolOutcome::RuntimeDependent { declared } if declared.token == 2));
}

#[test]
fn the_same_token_in_two_spaces_is_not_confused() {
    let pool = vec![
        rec(PoolSpace::DexStrings, 1, PoolKind::String),
        rec(PoolSpace::DexTypes, 1, PoolKind::Class),
        rec(PoolSpace::DexMethods, 1, PoolKind::Method),
    ];
    let CpoolOutcome::Entry { record, .. } = resolve_cpool(DALVIK, &pool, 0, 1, 5) else {
        panic!("CLASSREF resolves in DexTypes");
    };
    assert_eq!(record.space, PoolSpace::DexTypes);
    let CpoolOutcome::Entry { record, .. } = resolve_cpool(DALVIK, &pool, 0, 1, 0) else {
        panic!("METHOD resolves in DexMethods");
    };
    assert_eq!(record.space, PoolSpace::DexMethods);
}

#[test]
fn what_the_pool_cannot_answer_is_unresolved_not_zero() {
    use CpoolUnresolved::*;
    let pool = jvm_pool();
    let un = |out| match out {
        CpoolOutcome::Unresolved(why) => why,
        other => panic!("expected unresolved, got {other:?}"),
    };
    assert_eq!(
        un(resolve_cpool("x86:LE:64:default", &pool, 0, 2, 11)),
        UnknownLanguage
    );
    assert_eq!(un(resolve_cpool(JVM, &pool, 0, 2, 99)), UnknownTag);
    assert_eq!(un(resolve_cpool(JVM, &pool, 0, 2, u64::MAX)), UnknownTag);
    // arraylength (17) and newarray (14) take no pool entry.
    assert_eq!(un(resolve_cpool(JVM, &pool, 0, 0, 17)), NoPoolEntry);
    assert_eq!(un(resolve_cpool(JVM, &pool, 0, 10, 14)), NoPoolEntry);
    assert_eq!(un(resolve_cpool(JVM, &pool, 0, 4, 11)), NoRecord);
    assert_eq!(
        un(resolve_cpool(JVM, &pool, 0, u64::from(u32::MAX) + 3, 11)),
        NoRecord
    );
    // #3 is a Class: GETFIELD asks for a Field.
    assert_eq!(un(resolve_cpool(JVM, &pool, 0, 3, 2)), KindMismatch);
    assert_eq!(un(resolve_cpool(JVM, &[], 0, 2, 11)), NoRecord);
}
