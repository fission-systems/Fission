//! A jump-table switch is on the value that indexes the table, with the
//! table's slot numbers as its case values, or on the value that index was
//! taken from, with the values the source compares.
use std::path::PathBuf;
use std::process::Command;

fn decompile(function: &str) -> String {
    decompile_fixture("x64_static_switch_no_reloc.elf", function)
}

fn decompile_fixture(fixture: &str, function: &str) -> String {
    let binary = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fission-sleigh/fixtures")
        .join(fixture);
    let output = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["decomp"])
        .arg(&binary)
        .args(["--addr", function, "--no-db"])
        .output()
        .expect("run the CLI");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn the_switch_is_on_the_table_index_not_on_the_loaded_target() {
    // `cmp edi, 3; ja default; jmp [table + rdi*8]` -- four slots.
    let code = decompile("0x1002030");
    assert!(
        code.contains("switch (a1)"),
        "the selector must be the argument that indexes the table:\n{code}"
    );
    // A selector that is a variable nothing assigns reads garbage.
    assert!(!code.contains("switch (v"), "{code}");
}

/// Position-independent code stores the table as offsets from its own base, so
/// the dispatch is `base + table[c - 43]`. The index is taken from a copy of
/// `c`, which still holds its value at the dispatch: the switch is on `c`, and
/// the slot numbers come back as the characters the source compares. The labels
/// must not carry the `- 43`, as they would with the index's slot numbers, nor
/// may the switch be on the variable the target was computed in.
#[test]
fn a_relative_table_switches_on_the_value_its_index_was_taken_from() {
    // See `x64_pie_relative_switch.c`: `switch (c)` over '+'..'0'.
    let code = decompile_fixture("x64_pie_relative_switch.elf", "0x1000");
    let (selector, cases) = switch_selector_and_cases(&code);
    // Nothing assigns the argument register, whose parameter is not recovered.
    let [argument] = unassigned_locals(&code)[..] else {
        panic!("only the argument is read unassigned:\n{code}");
    };
    assert!(
        code.contains(&format!("{selector} = {argument};"))
            && code.contains(&format!("{argument} - 43;")),
        "the selector must be `c`, not the index `c - 43`:\n{code}"
    );
    let cases: Vec<_> = cases
        .iter()
        .map(|(label, body)| (label.as_str(), body.as_str()))
        .collect();
    // ',' to '0'; '+' is slot 0, the `default:` arm behind the range check.
    assert_eq!(
        cases,
        [
            ("44", "22"),
            ("45", "33"),
            ("46", "44"),
            ("47", "55"),
            ("48", "66"),
        ],
        "{code}"
    );
    assert!(code.contains("default:\n            return 11;"), "{code}");
    // The table load is the dispatch, not a value the switch reads.
    assert!(!code.contains("8192"), "{code}");
}

/// Locals the function declares and never assigns. A read of one is a read of
/// nothing, which is how a leaked register or stack pointer prints.
fn unassigned_locals(code: &str) -> Vec<&str> {
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    lines
        .iter()
        .filter_map(|line| line.strip_suffix(';')?.rsplit_once(' '))
        .filter(|(declared_type, name)| {
            *declared_type != "return"
                && !declared_type.contains('=')
                && name
                    .strip_prefix('v')
                    .is_some_and(|index| index.parse::<u32>().is_ok())
        })
        .map(|(_, name)| name)
        .filter(|name| {
            !lines
                .iter()
                .any(|line| line.starts_with(&format!("{name} ")) && line.contains("= "))
        })
        .collect()
}

/// The text of the `switch` in `code`: its selector and each `case` label with
/// the first `return` after it.
fn switch_selector_and_cases(code: &str) -> (String, Vec<(String, String)>) {
    let mut selector = None;
    let mut cases: Vec<(String, String)> = Vec::new();
    for line in code.lines().map(str::trim) {
        if let Some(rest) = line
            .strip_prefix("switch (")
            .and_then(|rest| rest.strip_suffix(") {"))
        {
            selector = Some(rest.to_owned());
        } else if let Some(label) = line.strip_prefix("case ").and_then(|l| l.strip_suffix(':')) {
            cases.push((label.to_owned(), String::new()));
        } else if let Some(arm) = cases.last_mut()
            && arm.1.is_empty()
            && let Some(value) = line.strip_prefix("return ")
        {
            arm.1 = value.trim_end_matches(';').to_owned();
        }
    }
    (
        selector.unwrap_or_else(|| panic!("no switch recovered:\n{code}")),
        cases,
    )
}

/// At -O0 on PE x64 the index is spilled to the rsp frame and reloaded
/// (`mov rax, [rsp]`) in the block that loads the relative table, so the
/// block's own lowering shows the dispatch as a variable. The switch must still
/// be on the index (directly or through a widening local initialized from it),
/// with the table's slot numbers as case values: not on the
/// jump target (every label would then be a successor ordinal of an address),
/// and not on a read through a stack pointer nothing assigns.
#[test]
fn a_relative_table_indexed_from_a_stack_reload_switches_on_the_index() {
    // See `x64_pe_o0_stack_reload_switch.c`.
    let fixture = "x64_pe_o0_stack_reload_switch.pe";

    // `swa`: `switch (x)` over 0..=5, returning 11, 22, ... 66.
    let code = decompile_fixture(fixture, "0x140001000");
    let (selector, cases) = switch_selector_and_cases(&code);
    assert!(
        selector == "a1"
            || (selector.starts_with('v')
                && code.contains(&format!("{selector} = (unsigned long long)(uint)a1;"))),
        "the selector must be the argument index or its widening local:\n{code}"
    );
    for (slot, value) in [
        ("1", "22"),
        ("2", "33"),
        ("3", "44"),
        ("4", "55"),
        ("5", "66"),
    ] {
        assert!(
            cases.contains(&(slot.to_owned(), value.to_owned())),
            "slot {slot} must return {value}:\n{code}"
        );
    }

    // `swb`: `switch (x)` over 3..=9 with slot numbers `x - 3`. The selector
    // is the local holding that index, not the jump target.
    let code = decompile_fixture(fixture, "0x140001090");
    let (selector, cases) = switch_selector_and_cases(&code);
    assert!(
        code.contains(&format!("{selector} = (unsigned long long)(uint)")),
        "the selector must be the index local:\n{code}"
    );
    let labels: Vec<_> = cases.iter().map(|(label, _)| label.as_str()).collect();
    assert_eq!(labels, ["0", "1", "2", "3", "4", "6"], "{code}");
    assert_eq!(cases[0].1, "a2 + 1", "{code}");
    assert_eq!(cases[2].1, "a2 - 3", "{code}");
    assert_eq!(cases[5].1, "0 - a2", "{code}");

    // `swc`: `switch (x & 7)`, `r = 1, 4, 9, 16, 25, _, 49`.
    let code = decompile_fixture(fixture, "0x140001140");
    let (selector, cases) = switch_selector_and_cases(&code);
    assert!(
        code.contains(&format!("{selector} = (unsigned long long)(uint)")),
        "the selector must be the index local:\n{code}"
    );
    let labels: Vec<_> = cases.iter().map(|(label, _)| label.as_str()).collect();
    assert_eq!(labels, ["0", "1", "2", "3", "4", "6"], "{code}");
    // Slot 0 assigns 1, slot 6 assigns 49.
    assert!(code.contains("case 0:\n            v2 = 1;"), "{code}");
    assert!(code.contains("case 6:\n            v2 = 49;"), "{code}");
    // A read through `rsp`, which nothing assigns, would print as one.
    assert!(unassigned_locals(&code).is_empty(), "{code}");
}

/// A dispatch block that reloads the index from its frame slot (`mov rax,
/// [rsp]`) and then writes that slot (`mov qword [rsp], 0x1234`) before the
/// jump. The slot no longer holds the index at the end of the block, so the
/// dispatch must not be spelled with the slot's local (it would switch on
/// `0x1234`, which collapses the whole dispatch), and a load through `rsp`,
/// which nothing assigns, is no selector either. The index is the value the
/// reload produced: the builder emits it into its own binding at the reload,
/// before the store, and the switch is on that binding, with the table's slot
/// numbers as labels (slot i is `case i`, checked against the table; slot 0 is
/// the `default:` arm, as in the other switches here).
#[test]
fn a_dispatch_block_that_rewrites_the_index_slot_is_not_switched_on_the_slot() {
    // See `x64_pe_stack_reload_store_switch.c`.
    let code = decompile_fixture("x64_pe_stack_reload_store_switch.pe", "0x140001000");
    assert!(
        unassigned_locals(&code).is_empty(),
        "no read through an unassigned rsp:\n{code}"
    );
    // The slot is the variable the block writes 0x1234 to.
    let slot = code
        .lines()
        .find_map(|line| line.trim().strip_suffix(" = 4660;"))
        .unwrap_or_else(|| panic!("the slot store is kept:\n{code}"));
    let (selector, cases) = switch_selector_and_cases(&code);
    assert_ne!(
        selector, slot,
        "the slot was rewritten after the reload:\n{code}"
    );
    // The selector is the value the reload read, captured before the store
    // (`selector = slot; slot = 4660;`), not the computed jump target.
    let capture = code
        .find(&format!("{selector} = {slot};"))
        .unwrap_or_else(|| panic!("the selector must be the reloaded index:\n{code}"));
    let store = code
        .find(&format!("{slot} = 4660;"))
        .unwrap_or_else(|| panic!("the slot store is kept:\n{code}"));
    assert!(
        capture < store,
        "the index is captured before the store:\n{code}"
    );
    let cases: Vec<_> = cases
        .iter()
        .map(|(label, body)| (label.as_str(), body.as_str()))
        .collect();
    assert_eq!(
        cases,
        [
            ("1", "22"),
            ("2", "33"),
            ("3", "44"),
            ("4", "55"),
            ("5", "66"),
        ],
        "{code}"
    );
    // Slot 0 is the `default:` arm (11); the out-of-range guard returns -7.
    assert!(code.contains("default:\n            return 11;"), "{code}");
    assert!(code.contains("return -7;"), "{code}");
}
