use super::*;
use fission_sleigh::runtime::{RuntimeSleighFrontend, build_cfg_blocks};
use std::collections::{BTreeMap, BTreeSet};

/// `int fib_iter(int n) { int a = 0, b = 1; while (n-- > 0) { int t = a + b; a = b; b = t; } return a; }`
/// as `clang 18.1.3 -O2` (x86-64 ELF) emits it: a by-8 unrolled loop, a join,
/// and a remainder loop counted down from `n & 7`.
const FIB_ITER_O2: [u8; 93] = [
    0x85, 0xff, 0x7e, 0x13, 0x89, 0xf9, 0x83, 0xe1, 0x07, 0x83, 0xff, 0x08, 0x73, 0x0c, 0x31, 0xd2,
    0xbe, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x2e, 0x31, 0xc0, 0xc3, 0x81, 0xe7, 0xf8, 0xff, 0xff, 0x7f,
    0x31, 0xd2, 0xbe, 0x01, 0x00, 0x00, 0x00, 0x66, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x01, 0xf2, 0x01, 0xd6, 0x01, 0xf2, 0x01, 0xd6, 0x01, 0xf2, 0x01, 0xd6, 0x01, 0xf2, 0x01, 0xd6,
    0x83, 0xc7, 0xf8, 0x75, 0xeb, 0x89, 0xd0, 0x85, 0xc9, 0x74, 0x11, 0x0f, 0x1f, 0x44, 0x00, 0x00,
    0x89, 0xf0, 0x01, 0xf2, 0x89, 0xd6, 0x89, 0xc2, 0xff, 0xc9, 0x75, 0xf4, 0xc3,
];

fn lift_x86_64(code: &[u8], base: u64) -> PcodeFunction {
    let frontend =
        RuntimeSleighFrontend::new_for_language("x86:LE:64:default").expect("x86-64 runtime");
    let (mut ops, mut lengths, mut addresses) = (Vec::new(), BTreeMap::new(), Vec::new());
    let mut at = 0usize;
    while at < code.len() {
        let address = base + at as u64;
        let (lifted, length) = frontend
            .decode_and_lift_with_len(&code[at..], address)
            .unwrap_or_else(|e| panic!("lift at {at:#x}: {e}"));
        addresses.push(address);
        lengths.insert(address, length as u64);
        ops.extend(lifted);
        at += length as usize;
    }
    let blocks = build_cfg_blocks(
        base,
        &addresses,
        &lengths,
        ops,
        &BTreeSet::new(),
        &BTreeMap::new(),
        &BTreeSet::new(),
    );
    PcodeFunction { blocks }
}

fn render_fib_iter() -> String {
    let pcode = lift_x86_64(&FIB_ITER_O2, 0x1130);
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.image_base = 0;
    render_mlil_preview(&pcode, "fib_iter", 0x1130, &options).expect("renders")
}

/// Locals the body mentions that no statement assigns. A loop counter that is
/// decremented and tested but never assigned (`iVar6--`) is a read of a
/// variable nothing defines.
fn locals_never_assigned(code: &str) -> Vec<String> {
    let (_, body) = code.split_once("{\n").expect("function body");
    let (declarations, statements) = body.split_once("\n\n").expect("declarations, statements");
    declarations
        .lines()
        .filter_map(|line| line.trim().strip_suffix(';'))
        .filter_map(|declaration| declaration.rsplit([' ', '*']).next())
        .filter(|name| {
            let mentioned = statements
                .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                .any(|word| word == *name);
            let assigned = statements.lines().any(|line| {
                line.trim()
                    .strip_prefix(name)
                    .is_some_and(|rest| rest.starts_with(" = ") || rest.starts_with(" += "))
            });
            mentioned && !assigned
        })
        .map(str::to_string)
        .collect()
}

/// #1986: the remainder loop of clang's unroll-by-8 read a counter nothing
/// assigned, and the `n < 8` path never set `b = 1`.
#[test]
fn unrolled_remainder_loop_defines_its_counter_and_seeds_both_values() {
    let code = render_fib_iter();
    let undefined = locals_never_assigned(&code);
    assert!(
        undefined.is_empty(),
        "locals read but never assigned: {undefined:?}\n{code}"
    );
    // `b = 1` is seeded before the unrolled loop and again on the `n < 8`
    // path; the machine code sets `esi` on both.
    assert!(
        code.matches("= 1;").count() >= 2,
        "the n < 8 path must set b = 1 too:\n{code}"
    );
}
