//! What each relocated instruction field of an object refers to, and the i386
//! fields the loader applies so that code names what it uses.

use fission_loader::loader::LoadedBinary;
use fission_loader::loader::types::{RelocationOperand, RelocationOperandKind};
use std::path::Path;

fn load(name: &str) -> LoadedBinary {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fixtures")
        .join(name);
    LoadedBinary::from_file(&path).expect("load fixture")
}

/// The operands of the relocations against `symbol`, with their sites.
fn operands_of(binary: &LoadedBinary, symbol: &str) -> Vec<(u64, RelocationOperand)> {
    let mut operands: Vec<_> = binary
        .relocation_operands()
        .filter(|(site, _)| {
            binary.relocations.iter().any(|relocation| {
                relocation.address == *site && relocation.symbol_name.as_deref() == Some(symbol)
            })
        })
        .collect();
    operands.sort_by_key(|(site, _)| *site);
    operands
}

fn global_address(binary: &LoadedBinary, name: &str) -> u64 {
    binary
        .global_symbols
        .iter()
        .find_map(|(address, symbol)| (symbol == name).then_some(*address))
        .unwrap_or_else(|| panic!("no global {name}"))
}

/// The 32-bit field at `address`, which lies in an executable section.
fn field(binary: &LoadedBinary, address: u64) -> u32 {
    let bytes = binary
        .view_bytes(address, 4)
        .unwrap_or_else(|| panic!("no bytes at {address:#x}"));
    u32::from_le_bytes(bytes.try_into().expect("four bytes"))
}

#[test]
fn an_i386_objects_got_relative_fields_hold_the_symbols_address() {
    let binary = load("x86_reloc_object.o");
    let counter = global_address(&binary, "counter");
    let operands = operands_of(&binary, "counter");
    assert_eq!(operands.len(), 2, "{operands:?}");
    for (site, operand) in operands {
        assert_eq!(operand.kind, RelocationOperandKind::GotRelative);
        assert_eq!(operand.addend, 0);
        assert_eq!(operand.value as u64, counter, "operand at {site:#x}");
        assert_eq!(u64::from(field(&binary, site)), counter);
    }
    assert!(
        operands_of(&binary, "_GLOBAL_OFFSET_TABLE_")
            .iter()
            .all(|(_, operand)| operand.kind == RelocationOperandKind::GotBase),
    );
}

#[test]
fn an_i386_objects_calls_reach_the_external_symbol() {
    let binary = load("x86_reloc_object.o");
    let external = binary
        .functions
        .iter()
        .find(|function| function.name == "external_sink")
        .expect("the undefined function")
        .address;
    assert!(
        external < 1 << 32,
        "{external:#x} does not fit a 32-bit field"
    );
    let calls: Vec<u64> = binary
        .relocations
        .iter()
        .filter(|relocation| relocation.symbol_name.as_deref() == Some("external_sink"))
        .map(|relocation| relocation.address)
        .collect();
    assert_eq!(calls.len(), 2);
    for site in calls {
        let target = (site + 4).wrapping_add(u64::from(field(&binary, site))) as u32;
        assert_eq!(u64::from(target), external, "call at {site:#x}");
    }
}

#[test]
fn an_x86_64_objects_rip_relative_fields_keep_their_addends() {
    let binary = load("x64_reloc_object.o");
    let operands = operands_of(&binary, "counter");
    assert!(!operands.is_empty());
    for (_, operand) in operands {
        assert_eq!(operand.kind, RelocationOperandKind::PcRelative);
        assert_eq!(operand.addend, -4);
    }
}

/// `--emit-relocs` keeps the `R_386_TLS_LE` entry, but its `SHT_REL` addend
/// was in the field that now holds the thread-pointer offset.
#[test]
fn a_linked_i386_thread_local_addend_is_recovered_from_the_symbol() {
    let binary = load("x86_tls_emit_relocs.elf");
    let operands = operands_of(&binary, "second");
    let [(_, operand)] = operands[..] else {
        panic!("{operands:?}");
    };
    assert_eq!(operand.kind, RelocationOperandKind::ThreadOffset);
    // `second[1]` is the last four bytes of the TLS block, below the pointer.
    assert_eq!(operand.value, -4);
    assert_eq!(operand.addend, 4);
    // The absolute field of `table` has no addend left to read.
    assert_eq!(operands_of(&binary, "table"), vec![]);
}

/// The loader applies no RV32 relocation, so the operand says the field is
/// still to be added.
#[test]
fn an_rv32_objects_low_parts_are_marked_unapplied() {
    let binary = load("riscv32_reloc_object.o");
    let kinds = |symbol| -> Vec<RelocationOperandKind> {
        operands_of(&binary, symbol)
            .iter()
            .map(|(_, operand)| operand.kind)
            .collect()
    };
    assert_eq!(kinds("table"), [RelocationOperandKind::UnappliedLow]);
    assert_eq!(kinds("second"), [RelocationOperandKind::ThreadAccess]);
}

/// A COMMON symbol's `st_value` is its alignment, not an address. Named there,
/// `x` and `y` shared address 4: only `x` had a declaration, and stores to `y`
/// were removed as writes to an unread local.
#[test]
fn common_symbols_get_slots_of_their_own() {
    for fixture in [
        "x64_common_object.o",
        "x86_common_object.o",
        "arm_common_object.o",
    ] {
        let binary = load(fixture);
        let [x, y, table] = ["x", "y", "table"].map(|name| global_address(&binary, name));
        let mut blocks = [(x, 4), (y, 4), (table, 64)];
        blocks.sort_unstable();
        for [(start, size), (next, _)] in blocks.array_windows() {
            assert!(start + size <= *next, "{fixture}: {blocks:x?}");
        }
        assert_eq!(
            binary.global_symbol_sizes.get(&table),
            Some(&64),
            "{fixture}"
        );
        assert!(!binary.global_symbols.contains_key(&4), "{fixture}");
    }
}

#[test]
fn relocations_against_common_symbols_hold_their_slots() {
    let x64 = load("x64_common_object.o");
    for name in ["x", "y"] {
        let address = global_address(&x64, name);
        let [(site, operand)] = operands_of(&x64, name)[..] else {
            panic!("one operand of {name}");
        };
        // The field is the last four bytes of its instruction.
        assert_eq!((site + 4).wrapping_add_signed(operand.value), address);
    }
    let i386 = load("x86_common_object.o");
    for name in ["x", "y", "table"] {
        let address = global_address(&i386, name);
        let [(_, operand)] = operands_of(&i386, name)[..] else {
            panic!("one operand of {name}");
        };
        assert_eq!(operand.value as u64, address, "{name}");
    }
}
