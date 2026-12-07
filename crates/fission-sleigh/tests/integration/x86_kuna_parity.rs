//! x86 lifts that disagreed with the Intel SDM, found by triaging the fixes the Kuna
//! decompiler made to its copy of the Ghidra specs (`scripts/sleigh/apply_x86_kuna_parity.py`).
//! Each test fails against the unmodified Ghidra 12.2 `.sla`.
//!
//! Encodings were produced with `llvm-mc --triple=x86_64` / `--triple=i686 --show-encoding`.

use std::collections::BTreeMap;

use fission_core::architecture::BinaryLoadSpec;
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::{
    register_map_for_load_spec, userop_map_for_load_spec, DecodedInstruction, RuntimeSleighFrontend,
};

const X64: &str = "x86:LE:64:default";
const X32: &str = "x86:LE:32:default";

struct Lifter {
    frontend: RuntimeSleighFrontend,
    userops: BTreeMap<u32, String>,
    registers: std::collections::HashMap<String, (u64, u64, u32)>,
}

impl Lifter {
    fn new(language: &str) -> Self {
        let spec = BinaryLoadSpec::new("ELF", 0, language, "gcc", "unit-test");
        Self {
            frontend: RuntimeSleighFrontend::new_for_language(language).expect("x86 frontend"),
            userops: userop_map_for_load_spec(&spec).expect("userops"),
            registers: register_map_for_load_spec(&spec).expect("registers"),
        }
    }

    fn decode(&self, bytes: &[u8], addr: u64) -> DecodedInstruction {
        let decoded = self
            .frontend
            .decode_window(bytes, addr, 1)
            .unwrap_or_else(|err| panic!("decode {bytes:02x?}: {err:#}"));
        assert_eq!(decoded.len(), 1, "{bytes:02x?}");
        decoded.into_iter().next().unwrap()
    }

    fn lift(&self, bytes: &[u8], addr: u64) -> (Vec<PcodeOp>, u64) {
        self.frontend
            .decode_and_lift_with_len(bytes, addr)
            .unwrap_or_else(|err| panic!("lift {bytes:02x?}: {err:#}"))
    }

    fn reg(&self, name: &str) -> (u64, u32) {
        let &(_, offset, size) = self
            .registers
            .get(name)
            .unwrap_or_else(|| panic!("register {name}"));
        (offset, size)
    }

    fn is_reg(&self, vn: &Varnode, name: &str) -> bool {
        let (offset, size) = self.reg(name);
        !vn.is_constant && vn.offset == offset && vn.size == size
    }

    fn userop_name(&self, op: &PcodeOp) -> Option<&str> {
        if op.opcode != PcodeOpcode::CallOther {
            return None;
        }
        let id = u32::try_from(op.inputs.first()?.offset).ok()?;
        self.userops.get(&id).map(String::as_str)
    }

    fn callother<'a>(&self, ops: &'a [PcodeOp], name: &str) -> Option<&'a PcodeOp> {
        ops.iter().find(|op| self.userop_name(op) == Some(name))
    }

    /// The op that last writes register `name`.
    fn last_write<'a>(&self, ops: &'a [PcodeOp], name: &str) -> Option<&'a PcodeOp> {
        ops.iter()
            .rev()
            .find(|op| op.output.as_ref().is_some_and(|o| self.is_reg(o, name)))
    }
}

fn is_const(vn: &Varnode, value: u64) -> bool {
    vn.is_constant && vn.offset == value
}

/// SDM Vol. 2A, 2.2.1: a REX prefix that a legacy prefix follows is ignored. Upstream read
/// the second prefix as the opcode and the decode failed.
#[test]
fn rex_followed_by_a_legacy_prefix_is_ignored() {
    let x = Lifter::new(X64);

    // F3 REX.W 67 AB: the REX is ignored, so this is `rep stosd` with 32-bit addressing.
    let ins = x.decode(&[0xf3, 0x48, 0x67, 0xab], 0x1000);
    assert_eq!(ins.length, 4);
    assert!(
        ins.instruction_text().starts_with("stosd"),
        "{}",
        ins.instruction_text()
    );
    assert!(
        ins.instruction_text().contains("EDI"),
        "{}",
        ins.instruction_text()
    );

    // 66 REX.W 67 F3 AB: 0x66 survives, the REX does not: `rep stosw`.
    let ins = x.decode(&[0x66, 0x48, 0x67, 0xf3, 0xab], 0x1000);
    assert_eq!(ins.length, 5);
    assert!(
        ins.instruction_text().starts_with("stosw"),
        "{}",
        ins.instruction_text()
    );

    // REX.W 67 F3 REX.W A5: the last REX is adjacent to the opcode, so it applies: `movsq`.
    let ins = x.decode(&[0x48, 0x67, 0xf3, 0x48, 0xa5], 0x1000);
    assert_eq!(ins.length, 5);
    assert!(
        ins.instruction_text().starts_with("movsq"),
        "{}",
        ins.instruction_text()
    );

    // A REX that is the last prefix still applies.
    let ins = x.decode(&[0xf3, 0x48, 0xab], 0x1000);
    assert!(
        ins.instruction_text().starts_with("stosq"),
        "{}",
        ins.instruction_text()
    );
}

/// SDM Vol. 3C, 31.2: VMsucceed clears CF, PF, AF, ZF, SF and OF; VMfailInvalid sets CF;
/// VMfailValid sets ZF. Upstream left the flags alone.
#[test]
fn vmx_instructions_set_cf_and_zf_from_the_status() {
    let x = Lifter::new(X64);
    for (name, bytes, userop) in [
        ("vmwrite rax, rcx", &[0x0f, 0x79, 0xc1][..], "vmwrite"),
        ("vmxon [rax]", &[0xf3, 0x0f, 0xc7, 0x30][..], "vmxon"),
        ("vmclear [rax]", &[0x66, 0x0f, 0xc7, 0x30][..], "vmclear"),
        ("vmlaunch", &[0x0f, 0x01, 0xc2][..], "vmlaunch"),
        ("vmread rcx, rax", &[0x0f, 0x78, 0xc1][..], "vmread"),
    ] {
        let (ops, _) = x.lift(bytes, 0x1000);
        // VMREAD yields a value, so its status comes from `vmx_status`.
        let status_op = x
            .callother(
                &ops,
                if userop == "vmread" {
                    "vmx_status"
                } else {
                    userop
                },
            )
            .unwrap_or_else(|| panic!("{name}: no status userop"));
        let status = status_op
            .output
            .as_ref()
            .unwrap_or_else(|| panic!("{name}: userop has no output"));

        let writes = |flag: &str| {
            x.last_write(&ops, flag)
                .unwrap_or_else(|| panic!("{name}: {flag} not written"))
        };
        let zf = writes("ZF");
        assert_eq!(zf.opcode, PcodeOpcode::IntEqual, "{name}");
        assert!(
            is_const(&zf.inputs[1], 1) && zf.inputs[0].offset == status.offset,
            "{name}: ZF = (status == 1)"
        );
        let cf = writes("CF");
        assert_eq!(cf.opcode, PcodeOpcode::IntEqual, "{name}");
        assert!(
            is_const(&cf.inputs[1], 2) && cf.inputs[0].offset == status.offset,
            "{name}: CF = (status == 2)"
        );
        for flag in ["OF", "SF", "AF", "PF"] {
            let w = writes(flag);
            assert!(
                w.opcode == PcodeOpcode::Copy && is_const(&w.inputs[0], 0),
                "{name}: {flag} cleared"
            );
        }
    }
}

/// SDM Vol. 3C, VMPTRST: the current VMCS pointer is stored to the operand, and the
/// instruction always succeeds. Upstream passed the operand to the userop as an input.
#[test]
fn vmptrst_stores_the_vmcs_pointer_and_succeeds() {
    let x = Lifter::new(X64);
    let (ops, _) = x.lift(&[0x0f, 0xc7, 0x38], 0x1000);
    let ptr = x.callother(&ops, "vmptrst").expect("vmptrst userop");
    let out = ptr
        .output
        .as_ref()
        .expect("vmptrst returns the VMCS pointer");
    assert!(
        ops.iter().any(|op| op.opcode == PcodeOpcode::Store
            && op
                .inputs
                .last()
                .is_some_and(|v| v.offset == out.offset && !v.is_constant)),
        "the pointer is stored to the memory operand"
    );
    for flag in ["CF", "ZF", "OF", "SF", "AF", "PF"] {
        let w = x
            .last_write(&ops, flag)
            .unwrap_or_else(|| panic!("{flag} not cleared"));
        assert!(
            w.opcode == PcodeOpcode::Copy && is_const(&w.inputs[0], 0),
            "{flag}"
        );
    }
}

/// SDM Vol. 2B, UIRET: RIP, RFLAGS and RSP are popped in that order and RSP becomes the
/// third value. Upstream popped into RSP and then added 8 to the new value.
/// TESTUI: CF := UIF, and ZF, AF, OF, PF, SF are cleared.
#[test]
fn uiret_loads_rsp_from_the_stack_and_testui_clears_the_flags() {
    let x = Lifter::new(X64);
    let (ops, _) = x.lift(&[0xf3, 0x0f, 0x01, 0xec], 0x1000);
    let rsp = x.last_write(&ops, "RSP").expect("RSP written");
    assert_eq!(
        rsp.opcode,
        PcodeOpcode::Copy,
        "RSP is the popped value, not popped value + 8"
    );
    assert_eq!(
        ops.iter()
            .filter(|op| op.opcode == PcodeOpcode::Load)
            .count(),
        3,
        "three pops"
    );

    let (ops, _) = x.lift(&[0xf3, 0x0f, 0x01, 0xed], 0x1000);
    for flag in ["ZF", "SF", "OF", "AF", "PF"] {
        let w = x
            .last_write(&ops, flag)
            .unwrap_or_else(|| panic!("{flag} not cleared"));
        assert!(
            w.opcode == PcodeOpcode::Copy && is_const(&w.inputs[0], 0),
            "{flag}"
        );
    }
}

/// SDM Vol. 2C, VGATHERPF0/1: the operand is a VSIB memory operand whose index is a vector
/// register. Upstream decoded a plain `m32` (index read as a general register) and loaded a
/// dword the instruction never reads.
#[test]
fn gather_prefetch_names_its_vector_index_and_loads_nothing() {
    let x = Lifter::new(X64);
    for (bytes, mnemonic, index) in [
        (
            &[0x62, 0xf2, 0x7d, 0x49, 0xc6, 0x0c, 0x80][..],
            "vgatherpf0dps",
            "ZMM0",
        ),
        (
            &[0x62, 0xf2, 0xfd, 0x49, 0xc7, 0x14, 0xc0][..],
            "vgatherpf1qpd",
            "ZMM0",
        ),
        (
            &[0x62, 0xf2, 0xfd, 0x4a, 0xc6, 0x0c, 0xc8][..],
            "vgatherpf0dpd",
            "YMM1",
        ),
    ] {
        let ins = x.decode(bytes, 0x1000);
        assert!(
            ins.mnemonic.eq_ignore_ascii_case(mnemonic),
            "{}",
            ins.instruction_text()
        );
        assert!(
            ins.instruction_text().contains(index),
            "{}",
            ins.instruction_text()
        );
        let (ops, _) = x.lift(bytes, 0x1000);
        assert!(
            !ops.iter().any(|op| op.opcode == PcodeOpcode::Load),
            "{mnemonic}: a prefetch reads nothing"
        );
    }
}

/// SDM Vol. 2A, BOUND: #BR when the signed index is outside [lower, upper], the two
/// adjacent limits at the operand width. Upstream lifted it to no operations.
#[test]
fn bound_keeps_its_range_check() {
    let x = Lifter::new(X32);
    // bound ecx, [eax]; bound cx, [eax]. Padding: the decoder reads past the instruction.
    for (bytes, userop, width) in [
        (
            &[0x62, 0x08, 0x90, 0x90, 0x90, 0x90][..],
            "x86_bound_check32",
            4u32,
        ),
        (
            &[0x66, 0x62, 0x08, 0x90, 0x90, 0x90][..],
            "x86_bound_check16",
            2u32,
        ),
    ] {
        let (ops, _) = x.lift(bytes, 0x401000);
        let check = x
            .callother(&ops, userop)
            .unwrap_or_else(|| panic!("{userop} missing: {ops:?}"));
        assert!(check.output.is_none(), "{userop} is a side effect only");
        assert_eq!(check.inputs.len(), 4, "{userop}(index, lower, upper)");
        assert!(x.is_reg(&check.inputs[1], if width == 4 { "ECX" } else { "CX" }));
        let loads: Vec<_> = ops
            .iter()
            .filter(|op| op.opcode == PcodeOpcode::Load)
            .collect();
        assert_eq!(loads.len(), 2, "lower and upper");
        assert!(loads
            .iter()
            .all(|l| l.output.as_ref().unwrap().size == width));
        assert!(
            ops.iter()
                .any(|op| op.opcode == PcodeOpcode::IntAdd
                    && is_const(&op.inputs[1], u64::from(width))),
            "upper = lower + {width}"
        );
    }
}

/// SDM Vol. 2B, RDTSC (and RDPMC, XGETBV): the result goes to EDX:EAX, and in 64-bit mode
/// writing a 32-bit register clears bits 63:32 of the 64-bit one. Upstream kept the old
/// upper halves of RAX and RDX.
#[test]
fn rdtsc_rdpmc_xgetbv_zero_extend_into_rax_and_rdx() {
    let x = Lifter::new(X64);
    for (name, bytes) in [
        ("rdtsc", &[0x0f, 0x31][..]),
        ("rdpmc", &[0x0f, 0x33][..]),
        ("xgetbv", &[0x0f, 0x01, 0xd0][..]),
    ] {
        let (ops, _) = x.lift(bytes, 0x1000);
        for reg in ["RAX", "RDX"] {
            let w = x
                .last_write(&ops, reg)
                .unwrap_or_else(|| panic!("{name}: {reg} not written"));
            assert_eq!(
                w.opcode,
                PcodeOpcode::IntZExt,
                "{name}: {reg} = zext(32-bit result)"
            );
        }
    }
    // 32-bit mode has no upper halves to clear.
    let x = Lifter::new(X32);
    let (ops, _) = x.lift(&[0x0f, 0x31], 0x401000);
    assert!(x
        .last_write(&ops, "EAX")
        .is_some_and(|w| w.opcode == PcodeOpcode::SubPiece));
}

/// SDM Vol. 2A, CALL/JMP/Jcc: with a 16-bit operand size, `tempEIP := tempEIP AND 0000FFFFH`.
/// In 32-bit code a 0x66 prefix selects it. Upstream kept the high half of the next
/// instruction's address.
#[test]
fn operand_size_prefixed_near_branches_truncate_the_target_to_16_bits() {
    let x = Lifter::new(X32);
    // 66 E8 00 00: call; 66 E9 10 00: jmp; 66 0F 84 10 00: jz; 66 E8 F0 FF: call backwards.
    for (bytes, target) in [
        (&[0x66, 0xe8, 0x00, 0x00][..], 0x1004u64),
        (&[0x66, 0xe9, 0x10, 0x00][..], 0x1014),
        (&[0x66, 0x0f, 0x84, 0x10, 0x00][..], 0x1015),
        (&[0x66, 0xe8, 0xf0, 0xff][..], 0x0ff4),
    ] {
        let ins = x.decode(bytes, 0x401000);
        assert_eq!(ins.direct_target, Some(target), "{bytes:02x?}");
    }
    // rel32 keeps the full address.
    let ins = x.decode(&[0xe8, 0x00, 0x00, 0x00, 0x00], 0x401000);
    assert_eq!(ins.direct_target, Some(0x401005));
}
