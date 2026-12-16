//! `CPOOLREF` answers from the loaded program's constant pool (ADR 0030).
//!
//! The JVM and Dalvik specs lower an instruction that names a pool entry to
//! `out = cpool(ref, token, TAG)`. The evaluator used to write `0` for every
//! one (and say so only in a counter). It now returns the entry's handle when
//! `ref` is the constant `0`, and otherwise leaves the output alone: a value it
//! cannot know is not written.
//!
//! The ops are built by hand in the shape the specs emit; the pool is the real
//! one the loader reads from a `javac` class file and a `dx` DEX file, and the
//! entries are picked by what they are (`println`, `add`), not by index, so
//! the assertions say what was looked up.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::pcode::eval::{CpoolContext, Evaluator};
use fission_loader::loader::cpool::{handle_of_record, record_of_handle};
use fission_loader::loader::{LoadedBinary, PoolKind, PoolRecord, PoolSpace};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_solver::Solver;

const JVM: &str = "JVM:BE:32:default";
const DALVIK: &str = "Dalvik:LE:32:DEX_Oreo";

// JVM tags (`JVM.slaspec`, `@define CPOOL_*`) and Dalvik tags.
const JVM_INVOKESTATIC: u64 = 10;
const JVM_INVOKEVIRTUAL: u64 = 11;
const JVM_GETFIELD: u64 = 2;
const JVM_ARRAYLENGTH: u64 = 17;
const DALVIK_STATIC_METHOD: u64 = 3;
const DALVIK_STRING: u64 = 4;
const DALVIK_ARRAYLENGTH: u64 = 6;

fn load(file: &str) -> LoadedBinary {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(file);
    LoadedBinary::from_file(&path).expect("committed fixture loads")
}

fn out(size: u32) -> Varnode {
    Varnode {
        space_id: 2,
        offset: 0x40,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(reference: Varnode, token: u64, tag: u64, output: Varnode) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::CPoolRef,
        address: 0x1000,
        output: Some(output),
        inputs: vec![
            reference,
            Varnode::constant(token as i64, 4),
            Varnode::constant(tag as i64, 4),
        ],
        asm_mnemonic: None,
    }
}

/// What a run of one `CPOOLREF` left behind.
struct Run {
    /// The output slot afterwards (the evaluator is handed a state whose slot
    /// holds `SENTINEL`, so "unwritten" is visible).
    out: u64,
    unimplemented: Option<PcodeOpcode>,
}

const SENTINEL: u64 = 0xA5A5_A5A5;
/// What a 1-byte output holds of `SENTINEL`.
const SENTINEL_BYTE: u64 = 0xA5;

fn run(language_id: &str, records: &[PoolRecord], op: &PcodeOp) -> Run {
    let mut state = MachineState::new();
    let mut solver = Solver::new();
    let output = op.output.clone().unwrap();
    let size = output.size as usize;
    state
        .write_space(
            output.space_id,
            output.offset,
            &SENTINEL.to_le_bytes()[..size],
        )
        .unwrap();
    let mut ev = Evaluator::concrete(&mut state, &mut solver).with_cpool(Some(CpoolContext {
        language_id,
        records,
    }));
    ev.step(op).expect("step");
    let unimplemented = ev.unimplemented;
    let bytes = state
        .read_space(output.space_id, output.offset, size)
        .unwrap();
    let mut le = [0u8; 8];
    le[..size].copy_from_slice(&bytes[..size]);
    Run {
        out: u64::from_le_bytes(le),
        unimplemented,
    }
}

fn find<'a>(records: &'a [PoolRecord], kind: PoolKind, name: &str) -> (usize, &'a PoolRecord) {
    records
        .iter()
        .enumerate()
        .find(|(_, r)| r.kind == kind && r.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no {kind:?} named {name} in {records:#?}"))
}

#[test]
fn a_jvm_invokestatic_returns_the_handle_of_the_method_it_names() {
    let binary = load("Hello.class");
    let (index, add) = find(&binary.pool_records, PoolKind::Method, "add");
    let r = run(
        JVM,
        &binary.pool_records,
        &op(
            Varnode::constant(0, 4),
            u64::from(add.token),
            JVM_INVOKESTATIC,
            out(4),
        ),
    );
    assert_eq!(r.unimplemented, None, "a resolved op is not a stub");
    assert_eq!(r.out, handle_of_record(index));
    assert_ne!(r.out, 0, "the handle is never the old fabricated 0");
    // The handle names the entry back: `Hello.add(II)I`.
    let named = record_of_handle(&binary.pool_records, r.out).unwrap();
    assert_eq!(named.name.as_deref(), Some("add"));
    assert_eq!(named.descriptor.as_deref(), Some("(II)I"));
}

#[test]
fn two_entries_get_two_handles_and_the_same_entry_the_same_handle() {
    let binary = load("Hello.class");
    let records = &binary.pool_records;
    let (_, add) = find(records, PoolKind::Method, "add");
    let (_, println) = find(records, PoolKind::Method, "println");
    let handle = |token: u32| {
        run(
            JVM,
            records,
            &op(
                Varnode::constant(0, 4),
                u64::from(token),
                JVM_INVOKEVIRTUAL,
                out(4),
            ),
        )
    };
    // `add` is a Methodref too; the tag only asks for a kind, not a call type.
    let (a1, a2, p) = (handle(add.token), handle(add.token), handle(println.token));
    assert_eq!(a1.out, a2.out);
    assert_ne!(a1.out, p.out);
}

/// The four DEX tables are separate index spaces: a token is looked up in the
/// table its tag names, never in another one that happens to hold that number.
#[test]
fn a_dex_token_is_looked_up_in_the_table_its_tag_names() {
    let binary = load("hello_038.dex");
    let records = &binary.pool_records;
    let first = |space| {
        records
            .iter()
            .find(|r| r.space == space)
            .expect("fixture has the table")
    };
    let (method, string) = (first(PoolSpace::DexMethods), first(PoolSpace::DexStrings));
    let zero = || Varnode::constant(0, 4);
    let ask = |token: u32, tag| run(DALVIK, records, &op(zero(), u64::from(token), tag, out(4)));

    let m = ask(method.token, DALVIK_STATIC_METHOD);
    let s = ask(string.token, DALVIK_STRING);
    assert_eq!(record_of_handle(records, m.out), Some(method));
    assert_eq!(record_of_handle(records, s.out), Some(string));
    assert_ne!(m.out, s.out);

    // A string token asked as a method (and the reverse) is not in that
    // table: unresolved, not the other table's entry.
    for wrong in [
        ask(string.token, DALVIK_STATIC_METHOD),
        ask(method.token, DALVIK_STRING),
    ] {
        assert_eq!(wrong.out, SENTINEL);
        assert_eq!(wrong.unimplemented, Some(PcodeOpcode::CPoolRef));
    }
}

/// `ref` is a runtime value (`getfield` of an object register): only the
/// declared entry is known, so nothing is written and the op is counted.
#[test]
fn a_runtime_reference_writes_nothing_and_is_counted() {
    let binary = load("Hello.class");
    let (_, add) = find(&binary.pool_records, PoolKind::Method, "add");
    let r = run(
        JVM,
        &binary.pool_records,
        &op(
            Varnode::constant(0x2000, 4),
            u64::from(add.token),
            JVM_INVOKEVIRTUAL,
            out(4),
        ),
    );
    assert_eq!(r.out, SENTINEL, "no value was fabricated");
    assert_eq!(r.unimplemented, Some(PcodeOpcode::CPoolRef));
}

#[test]
fn what_the_pool_does_not_hold_is_counted_not_zeroed() {
    let binary = load("Hello.class");
    let records = &binary.pool_records;
    let (_, add) = find(records, PoolKind::Method, "add");
    let zero = || Varnode::constant(0, 4);
    for (what, o) in [
        (
            "token past the pool",
            op(zero(), 9_999, JVM_INVOKESTATIC, out(4)),
        ),
        (
            "tag with no entry",
            op(zero(), u64::from(add.token), 99, out(4)),
        ),
        (
            "arraylength has no pool entry",
            op(zero(), 0, JVM_ARRAYLENGTH, out(4)),
        ),
        // `add` is a Methodref, `getfield` asks for a Fieldref.
        (
            "kind the tag cannot ask",
            op(zero(), u64::from(add.token), JVM_GETFIELD, out(4)),
        ),
    ] {
        let r = run(JVM, records, &o);
        assert_eq!(r.out, SENTINEL, "{what}: nothing may be written");
        assert_eq!(r.unimplemented, Some(PcodeOpcode::CPoolRef), "{what}");
    }
    let dex = load("hello_038.dex");
    let r = run(
        DALVIK,
        &dex.pool_records,
        &op(zero(), 0, DALVIK_ARRAYLENGTH, out(4)),
    );
    assert_eq!(
        (r.out, r.unimplemented),
        (SENTINEL, Some(PcodeOpcode::CPoolRef))
    );
}

#[test]
fn an_evaluator_with_no_program_resolves_nothing() {
    let mut state = MachineState::new();
    let mut solver = Solver::new();
    let mut ev = Evaluator::concrete(&mut state, &mut solver);
    ev.step(&op(Varnode::constant(0, 4), 1, JVM_INVOKESTATIC, out(4)))
        .expect("step");
    assert_eq!(ev.unimplemented, Some(PcodeOpcode::CPoolRef));
}

/// The handle is a record id, so it must not be cut to fit a narrower
/// output: a handle that does not fit is unresolved, not a wrong number.
#[test]
fn a_handle_that_does_not_fit_the_output_is_not_truncated() {
    let binary = load("Hello.class");
    let records = &binary.pool_records;
    let (index, add) = find(records, PoolKind::Method, "add");
    assert!(handle_of_record(index) > 0, "sanity");
    // Force a handle above 255 by padding the records before it with
    // same-space entries below its token. A 1-byte output cannot hold it.
    let mut padded: Vec<PoolRecord> = Vec::new();
    for t in 0..300u32 {
        let mut pad = records[index].clone();
        pad.token = add.token + 1000 + t;
        padded.push(pad);
    }
    let mut all: Vec<PoolRecord> = records.clone();
    all.extend(padded);
    all.sort_by_key(|r| (r.space, r.token));
    let last = all.len() - 1;
    let r = run(
        JVM,
        &all,
        &op(
            Varnode::constant(0, 4),
            u64::from(all[last].token),
            JVM_INVOKESTATIC,
            out(1),
        ),
    );
    assert!(handle_of_record(last) > 0xFF);
    assert_eq!(r.out, SENTINEL_BYTE);
    assert_eq!(r.unimplemented, Some(PcodeOpcode::CPoolRef));
}

/// Through the interpreter: the context it hands the evaluator is the loaded
/// program's own pool and language, not something the test supplied.
///
/// There is no `ArchInfo` for JVM yet (`ArchInfo::from_language_id` rejects it),
/// so the machine description is x86-64's; `CPOOLREF` reads nothing of it.
#[test]
fn the_interpreter_resolves_against_the_loaded_programs_pool() {
    use fission_emulator::block::GuestInsn;
    use fission_emulator::os::BareMetalEnv;
    use fission_emulator::{ArchInfo, Emulator};
    use fission_sleigh::runtime::RuntimeSleighFrontend;

    let binary = load("Hello.class");
    let (index, add) = find(&binary.pool_records, PoolKind::Method, "add");
    let token = add.token;
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("a JVM frontend")
        .into_iter()
        .next()
        .expect("a JVM frontend");
    let mut emu = Emulator::new(
        MachineState::new(),
        binary,
        sleigh,
        ArchInfo::x86_64_sysv(),
        Box::new(BareMetalEnv::new()),
    )
    .expect("emulator");

    let output = out(4);
    let insns = vec![GuestInsn {
        pc: 0x1000,
        len: 4,
        ops: vec![op(
            Varnode::constant(0, 4),
            u64::from(token),
            JVM_INVOKESTATIC,
            output.clone(),
        )],
    }];
    emu.interpret_translation_block(&insns).expect("block runs");

    assert!(
        emu.metrics.unimplemented_opcodes.is_empty(),
        "a resolved CPOOLREF is not an unimplemented op: {:?}",
        emu.metrics.unimplemented_opcodes
    );
    let bytes = emu
        .state
        .read_space(output.space_id, output.offset, 4)
        .unwrap();
    // The guest is big-endian (JVM), and the interpreter writes accordingly.
    let word: [u8; 4] = bytes[..4].try_into().unwrap();
    let got = if emu.state.spaces_layout.big_endian {
        u32::from_be_bytes(word)
    } else {
        u32::from_le_bytes(word)
    };
    assert_eq!(u64::from(got), handle_of_record(index));
}
