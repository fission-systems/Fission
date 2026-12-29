//! Every form each encoder emits, as recorded words: the golden objects do not
//! reach all of them. `UPDATE_GOLDEN=1` rewrites the fixtures.

use std::fmt::Write;
use std::path::PathBuf;

use super::aarch64::Aarch64;
use super::asm::{Alu, Assembler, Cmp, Reg};
use super::riscv64::Riscv64;

/// The values on both sides of the immediate and shift boundaries of both
/// targets.
const VALUES: [u64; 17] = [
    0,
    1,
    0x7f,
    0x7ff,
    0x800,
    0xfff,
    0x1000,
    0xffff,
    0x1_0000,
    0x7fff_f800,
    0x8000_0000,
    0x1234_5678_9abc_def0,
    0x1_0000_0000_0000,
    0x8000_0000_0000_0000,
    0xffff_0000_0000_0000,
    0xffff_ffff_0000_ffff,
    u64::MAX,
];

fn every_form(mut asm: impl Assembler) -> Vec<u32> {
    use Reg::{Arg, T0, T1, T2};
    let start = asm.code().label();
    let end = asm.code().label();
    asm.code().bind(start);
    for value in VALUES {
        asm.constant(T0, value);
        asm.constant(Arg(3), value);
        asm.multiply_constant(T1, Arg(7), value);
    }
    for offset in [0, 8, 12, 2040, 2048, 4088, 4096, 32760, 32768, 0x12340] {
        asm.load_stack(T1, offset);
        asm.store_stack(T2, offset);
        asm.stack_address(T0, offset);
    }
    for bytes in [1, 2, 4, 8] {
        for signed in [false, true] {
            asm.load(T0, T1, bytes, signed);
            asm.load(Arg(1), Arg(2), bytes, signed);
        }
        asm.store(T2, T0, bytes);
    }
    for bits in [1, 8, 16, 32, 64] {
        for signed in [false, true] {
            asm.extend(T1, T2, bits, signed);
        }
        asm.extend_for_abi(Arg(2), bits);
    }
    let operations = [
        Alu::Add,
        Alu::Sub,
        Alu::And,
        Alu::Or,
        Alu::Xor,
        Alu::Shl,
        Alu::Shr,
        Alu::Sar,
    ];
    for operation in operations {
        asm.alu(operation, T0, T1, T2);
        asm.alu(operation, Arg(0), Arg(1), Arg(0));
    }
    asm.multiply(T0, T1, T2);
    for signed in [false, true] {
        for remainder in [false, true] {
            asm.divide(T0, T1, T2, signed, remainder);
        }
    }
    for comparison in [Cmp::Eq, Cmp::Ne, Cmp::Lt, Cmp::Ltu, Cmp::Le, Cmp::Leu] {
        asm.compare(comparison, T0, T1, T2);
    }
    asm.jump(end);
    asm.jump(start);
    asm.branch_if_zero(T0, end);
    asm.branch_if_nonzero(Arg(0), start);
    asm.trap();
    asm.call("callee");
    asm.call_register(T0);
    asm.symbol_address(T1, "symbol");
    for frame in [16, 2048, 4096, 32768, 0x12340] {
        asm.prologue(frame);
        asm.epilogue(frame);
    }
    asm.code().bind(end);
    asm.finish().expect("every form encodes").words
}

fn check(target: &str, words: &[u32]) {
    let mut actual = String::new();
    for word in words {
        writeln!(actual, "{word:08x}").expect("write to a string");
    }
    // Read at run time: the compile cache is shared between worktrees.
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR").expect("run through cargo");
    let path = PathBuf::from(manifest).join(format!("fixtures/native_forms_{target}.hex"));
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, &actual).expect("write fixture");
    }
    let recorded = std::fs::read_to_string(&path).expect("read fixture");
    let differs = actual
        .lines()
        .zip(recorded.lines())
        .position(|(now, then)| now != then);
    assert!(
        actual == recorded,
        "{target}: {} words, {} recorded, first difference at line {:?}",
        actual.lines().count(),
        recorded.lines().count(),
        differs.map(|line| line + 1),
    );
}

#[test]
fn every_riscv64_form_is_encoded_as_recorded() {
    check("riscv64", &every_form(Riscv64::new().expect("encoder")));
}

#[test]
fn every_aarch64_form_is_encoded_as_recorded() {
    check("aarch64", &every_form(Aarch64::new().expect("encoder")));
}
