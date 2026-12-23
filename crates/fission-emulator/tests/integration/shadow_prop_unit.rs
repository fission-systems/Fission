//! Symbolic shadow propagation and the concolic branch gate, driven through
//! the interpreter by real x86-64 instructions.
//!
//! These once called the shadow callbacks directly; they are crate-private
//! now, so the same chain -- LOAD, COPY, ADD, STORE, compare, CBRANCH -- is
//! built from guest code instead, which also checks that the interpreter
//! calls them for each op.

use std::path::PathBuf;

use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::{Emulator, RunOutcome};
use fission_emulator::observe::ShadowMode;
use fission_emulator::os::BareMetalEnv;
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const CODE: u64 = 0x1000_0000;
const STACK_TOP: u64 = 0x2000_0000;
/// The page the input bytes are planted on.
const INPUT: u64 = 0x7000_0000;

/// A bare x86-64 machine with `code` at `CODE`, in symbolic shadow mode.
fn machine(code: &[u8]) -> Emulator {
    // Only here to give the frontend a load spec to resolve x86-64 from.
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_static_printf_malloc.elf");
    let binary = LoadedBinary::from_file(&path).expect("committed fixture loads");
    let load_spec = binary.load_spec().expect("load spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("an x86-64 frontend");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");

    let mut state = MachineState::new();
    let ram = state.ram_space();
    state
        .page_map
        .map_region(CODE, 0x1000, prot::VALID | prot::RX, true);
    state
        .page_map
        .map_region(INPUT, 0x1000, prot::VALID | prot::RW, true);
    state
        .page_map
        .map_region(STACK_TOP - 0x10000, 0x10000, prot::VALID | prot::RW, true);
    let enforce = std::mem::replace(&mut state.enforce_page_faults, false);
    state.write_space(ram, CODE, code).expect("code fits");
    state.enforce_page_faults = enforce;

    let mut emu = Emulator::new(state, binary, sleigh, arch, Box::new(BareMetalEnv::new()))
        .expect("emulator")
        .with_max_inst(Some(32));
    emu.set_shadow_mode(ShadowMode::Symbolic);
    emu.pc = CODE;
    emu.write_register_u64("RSP", STACK_TOP - 0x2000).unwrap();
    emu
}

/// Plant `bytes` at `INPUT`, each with a fresh symbolic variable, and return
/// the variables' node ids. The shadow goes on after the concrete write,
/// which clears the shadow of the bytes it overwrites.
fn plant_symbolic(emu: &mut Emulator, bytes: &[u8]) -> Vec<u32> {
    let ram = emu.state.ram_space();
    emu.state.write_space(ram, INPUT, bytes).expect("input");
    (0..bytes.len() as u64)
        .map(|i| {
            let node = emu.solver.register_var(format!("input_{i}"), 8);
            emu.state.set_shadow_memory(ram, INPUT + i, node);
            node
        })
        .collect()
}

/// The shadow node on each of a register's first `len` bytes.
fn register_shadow(emu: &Emulator, name: &str, len: u64) -> Vec<Option<u32>> {
    let &(space, offset, _) = emu
        .register_map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("missing register {name}"));
    (0..len)
        .map(|i| emu.state.get_shadow_memory(space, offset + i))
        .collect()
}

fn expr(emu: &Emulator, node: u32) -> String {
    format!(
        "{:?}",
        emu.solver.nodes().get(&node).expect("a solver node")
    )
}

/// ```text
/// 00: 48 BB 00 00 00 70 00 00 00 00  movabs rbx, 0x70000000
/// 0a: 0F B6 03                       movzx eax, byte [rbx]   ; LOAD
/// 0d: 89 C1                          mov ecx, eax            ; COPY
/// 0f: 83 C1 2A                       add ecx, 0x2A           ; ADD
/// 12: 88 4B 10                       mov [rbx+0x10], cl      ; STORE
/// 15: 83 F9 00                       cmp ecx, 0              ; compare
/// 18: 75 02                          jne 1c                  ; CBRANCH
/// 1a: EB FE                          jmp 1a
/// 1c: EB FE                          jmp 1c
/// ```
const LOAD_ADD_STORE_BRANCH: &[u8] = &[
    0x48, 0xBB, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00, 0x00, //
    0x0F, 0xB6, 0x03, //
    0x89, 0xC1, //
    0x83, 0xC1, 0x2A, //
    0x88, 0x4B, 0x10, //
    0x83, 0xF9, 0x00, //
    0x75, 0x02, //
    0xEB, 0xFE, //
    0xEB, 0xFE,
];
const BRANCH: u64 = CODE + 0x18;
const TAKEN: u64 = CODE + 0x1C;

/// A symbolic input byte, loaded, copied and added to, builds an `Add`
/// expression over the input (not the input's own node passed through), the
/// store carries it back to memory, and the branch on it records the
/// condition. With `concolic_stop_on_branch` the run stops at that branch.
#[test]
fn a_symbolic_load_reaches_the_store_and_the_branch_gate() {
    let mut emu = machine(LOAD_ADD_STORE_BRANCH);
    let input = plant_symbolic(&mut emu, &[0x2A])[0];
    emu.concolic_stop_on_branch = false;
    let _ = emu.resume().expect("run");
    assert_eq!(emu.pc, TAKEN, "0x2A + 0x2A is not zero, so jne is taken");
    assert!(!emu.sym_stop_requested, "record-only must not stop");

    let sum = register_shadow(&emu, "RCX", 1)[0].expect("ecx is symbolic");
    assert_ne!(sum, input, "the add made a new node, not the input's own");
    let sum_expr = expr(&emu, sum);
    assert!(
        sum_expr.contains("Add(") && sum_expr.contains("input_0"),
        "expected an Add over the input, got {sum_expr}"
    );

    let ram = emu.state.ram_space();
    assert_eq!(
        emu.state.get_shadow_memory(ram, INPUT + 0x10),
        Some(sum),
        "the store carried cl's node to memory"
    );

    assert_eq!(emu.sym_events.len(), 1, "one symbolic branch");
    let event = &emu.sym_events[0];
    assert_eq!(event.pc, BRANCH);
    assert!(event.condition_val_taken);
    assert_eq!(event.alt_addr, Some(BRANCH + 2), "the untaken fall-through");
    let condition = event.condition_node.expect("a condition node");
    assert!(
        expr(&emu, condition).contains("input_0"),
        "the condition depends on the input: {}",
        expr(&emu, condition)
    );

    // The same run with the gate armed stops at the branch.
    let mut emu = machine(LOAD_ADD_STORE_BRANCH);
    plant_symbolic(&mut emu, &[0x2A]);
    emu.concolic_stop_on_branch = true;
    let outcome = emu.resume().expect("run");
    assert_eq!(outcome, RunOutcome::SymGate);
    assert!(emu.sym_stop_requested);
    assert_eq!(emu.sym_events.len(), 1);
    assert_eq!(emu.sym_events[0].pc, BRANCH);
}

/// `jmp rax` with a symbolic target expression enumerates bounded targets and
/// records them on the symbolic branch event.
#[test]
fn a_symbolic_indirect_jump_records_candidate_targets() {
    let mut emu = machine(&[0xFF, 0xE0]); // jmp rax
    emu.concolic_stop_on_branch = true;
    let target_a = CODE + 0x40;
    let target_b = CODE + 0x80;
    let p = emu.solver.register_var("p".to_string(), 64);
    let p_expr = emu.solver.nodes().get(&p).unwrap().clone();
    let constraint = fission_solver::SymExpr::Or(
        Box::new(fission_solver::SymExpr::new_eq(
            p_expr.clone(),
            fission_solver::SymExpr::new_const(target_a, 64),
        )),
        Box::new(fission_solver::SymExpr::new_eq(
            p_expr,
            fission_solver::SymExpr::new_const(target_b, 64),
        )),
    );
    emu.solver.try_assert(constraint).unwrap();
    emu.write_register_u64("RAX", target_a).unwrap();
    let &(space, offset, size) = emu
        .register_map
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("RAX"))
        .map(|(_, location)| location)
        .expect("RAX");
    for i in 0..u64::from(size) {
        emu.state.set_shadow_memory(space, offset + i, p);
    }
    let outcome = emu.resume().expect("run");
    assert_eq!(outcome, RunOutcome::SymGate);
    assert_eq!(emu.pc, target_a);
    assert_eq!(emu.sym_events.len(), 1);
    let event = &emu.sym_events[0];
    assert_eq!(event.pc, CODE);
    assert_eq!(event.indirect_targets, vec![target_a, target_b]);
    assert_eq!(event.target_node, Some(p));
}

/// The same jump with RAX holding the target's eight byte slices: the
/// targets come from the whole value, not from byte 0 alone.
#[test]
fn a_symbolic_indirect_jump_takes_the_targets_whole_value() {
    use fission_solver::SymExpr;
    let mut emu = machine(&[0xFF, 0xE0]); // jmp rax
    emu.concolic_stop_on_branch = true;
    let target_a = CODE + 0x40;
    let target_b = CODE + 0x80;
    let p = emu.solver.register_var("p".to_string(), 64);
    let p_expr = emu.solver.nodes().get(&p).unwrap().clone();
    emu.solver
        .try_assert(SymExpr::Or(
            Box::new(SymExpr::new_eq(
                p_expr.clone(),
                SymExpr::new_const(target_a, 64),
            )),
            Box::new(SymExpr::new_eq(
                p_expr.clone(),
                SymExpr::new_const(target_b, 64),
            )),
        ))
        .unwrap();
    emu.write_register_u64("RAX", target_a).unwrap();
    let &(space, offset, size) = emu
        .register_map
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("RAX"))
        .map(|(_, location)| location)
        .expect("RAX");
    for i in 0..u64::from(size) {
        let slice = emu.solver.register_node(SymExpr::Extract {
            expr: Box::new(p_expr.clone()),
            lsb: (i * 8) as u32,
            size: 8,
        });
        emu.state.set_shadow_memory(space, offset + i, slice);
    }
    let outcome = emu.resume().expect("run");
    assert_eq!(outcome, RunOutcome::SymGate);
    assert_eq!(emu.sym_events.len(), 1);
    assert_eq!(emu.sym_events[0].indirect_targets, vec![target_a, target_b]);
}

/// ```text
/// 00: 48 BB 00 00 00 70 00 00 00 00  movabs rbx, 0x70000000
/// 0a: 48 8B 03                       mov rax, [rbx]          ; LOAD
/// 0d: 48 89 C2                       mov rdx, rax            ; COPY
/// 10: EB FE                          jmp 10
/// ```
const LOAD_COPY: &[u8] = &[
    0x48, 0xBB, 0x00, 0x00, 0x00, 0x70, 0x00, 0x00, 0x00, 0x00, //
    0x48, 0x8B, 0x03, //
    0x48, 0x89, 0xC2, //
    0xEB, 0xFE,
];

/// A value loaded from bytes that carry different symbolic nodes, then
/// copied, keeps each byte's own source: byte 1 of the copy is byte 1 of
/// the input, not a repeat of byte 0, and a concrete byte stays its
/// concrete value. The LOAD builds the value from its bytes; the COPY
/// carries it whole.
#[test]
fn shadow_copy_keeps_each_bytes_own_node() {
    use fission_solver::{SatResult, SymExpr};
    let mut emu = machine(LOAD_COPY);
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, INPUT, &[1, 2, 3, 4, 5, 6, 7, 8])
        .expect("input");
    // Bytes 0-2 symbolic, byte 3 onward concrete.
    let nodes = plant_symbolic(&mut emu, &[1, 2, 3]);
    let _ = emu.resume().expect("run");
    assert_eq!(emu.pc, CODE + 0x10);

    let rdx = register_shadow(&emu, "RDX", 8);
    let value = rdx[0].expect("RDX is symbolic");
    assert!(rdx.iter().all(|node| *node == Some(value)));
    let value = emu.solver.nodes().get(&value).expect("node").clone();
    assert_eq!(value.get_bit_width(), 64);
    let input = |i: usize, byte: u64| {
        let var = emu.solver.nodes().get(&nodes[i]).expect("input").clone();
        SymExpr::new_eq(var, SymExpr::new_const(byte, 8))
    };
    let constraints = [
        input(0, 0x11),
        input(1, 0x22),
        input(2, 0x33),
        SymExpr::new_neq(value, SymExpr::new_const(0x0807_0605_0433_2211, 64)),
    ];
    assert_eq!(
        emu.solver
            .check_sat_with_oracle(None, &constraints)
            .expect("solver"),
        SatResult::Unsat
    );
}
