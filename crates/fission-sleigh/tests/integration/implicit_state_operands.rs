//! Architectural state an instruction reads or writes that its p-code left out: the circular
//! start register and the `decbin` predicate on Hexagon, the graphics status register, the
//! accumulator and the condition codes of SPARC VIS, and the microMIPS exception returns, which
//! lifted to nothing. Each was fixed by a `scripts/sleigh/apply_*.py` named in the change log of
//! `specs/README.md`; the expected operands are the architecture manuals'. Encodings are from
//! `llvm-mc`.

use std::collections::{BTreeMap, HashMap};

use fission_core::architecture::BinaryLoadSpec;
use fission_pcode_ir::space::is_register_varnode;
use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::{
    register_map_for_load_spec, userop_map_for_load_spec, RuntimeSleighFrontend,
};

struct Lifter {
    frontend: RuntimeSleighFrontend,
    userops: BTreeMap<u32, String>,
    registers: HashMap<String, (u64, u64, u32)>,
}

impl Lifter {
    fn new(language: &str) -> Self {
        let spec = BinaryLoadSpec::new("ELF", 0, language, "default", "unit-test");
        Self {
            frontend: RuntimeSleighFrontend::new_for_language(language).expect("frontend"),
            userops: userop_map_for_load_spec(&spec).expect("userops"),
            registers: register_map_for_load_spec(&spec).expect("registers"),
        }
    }

    /// Lifts one instruction; `alternate_mode` selects the ISA mode an odd address would
    /// (microMIPS).
    fn lift(&self, code: &[u8], alternate_mode: bool) -> Vec<PcodeOp> {
        let mut window = code.to_vec();
        window.extend_from_slice(&[0u8; 12]);
        let context = alternate_mode
            .then(|| self.frontend.low_bit_code_mode_override())
            .flatten();
        self.frontend
            .decode_and_lift_with_context_override(&window, 0x1000, context)
            .unwrap_or_else(|err| panic!("lift {code:02x?}: {err:#}"))
            .0
    }

    /// The offset and size of a register.
    fn register(&self, name: &str) -> (u64, u32) {
        let (_, offset, size) = self.registers[name];
        (offset, size)
    }

    fn is(&self, varnode: &Varnode, name: &str) -> bool {
        !varnode.is_constant
            && is_register_varnode(varnode)
            && (varnode.offset, varnode.size) == self.register(name)
    }

    /// Whether `varnode` lies inside the register `name`, as a truncation of it does.
    fn within(&self, varnode: &Varnode, name: &str) -> bool {
        let (offset, size) = self.register(name);
        !varnode.is_constant
            && is_register_varnode(varnode)
            && varnode.offset >= offset
            && varnode.offset + u64::from(varnode.size) <= offset + u64::from(size)
    }

    fn reads(&self, ops: &[PcodeOp], name: &str) -> bool {
        ops.iter()
            .any(|op| op.inputs.iter().any(|v| self.within(v, name)))
    }

    fn writes(&self, ops: &[PcodeOp], name: &str) -> bool {
        ops.iter()
            .any(|op| op.output.as_ref().is_some_and(|v| self.within(v, name)))
    }

    /// The user operation `name` of one instruction: its operands after the userop id.
    fn call<'a>(&self, ops: &'a [PcodeOp], name: &str) -> Option<&'a PcodeOp> {
        ops.iter().find(|op| {
            op.opcode == PcodeOpcode::CallOther
                && self.userops[&u32::try_from(op.inputs[0].offset).expect("userop id")] == name
        })
    }
}

#[test]
fn hexagon_circular_addressing_passes_the_circular_start_register() {
    let lifter = Lifter::new("Hexagon:LE:32:default");
    // Encoding, assembly, the modifier register and the start register it pairs with.
    for (word, asm, m, cs) in [
        (0x9981c020u32, "r0 = memw(r1++#4:circ(m0))", "M0", "CS0"),
        (0x9981e200, "r0 = memw(r1++I:circ(m1))", "M1", "CS1"),
        (0x99c2c1e0, "r1:0 = memd(r2++#-8:circ(m0))", "M0", "CS0"),
        (0xa941e202, "memh(r1++I:circ(m1)) = r2", "M1", "CS1"),
        (0xa901e208, "memb(r1++#1:circ(m1)) = r2", "M1", "CS1"),
    ] {
        let ops = lifter.lift(&word.to_le_bytes(), false);
        let call = lifter
            .call(&ops, "circularAdd")
            .unwrap_or_else(|| panic!("{asm}: no circularAdd in {ops:?}"));
        let args = &call.inputs[1..];
        assert_eq!(args.len(), 4, "{asm}: circularAdd(rx, inc, {m}, {cs})");
        assert!(lifter.is(&args[2], m), "{asm}: modifier {:?}", args[2]);
        assert!(lifter.is(&args[3], cs), "{asm}: start {:?}", args[3]);
    }
}

#[test]
fn hexagon_decbin_writes_its_predicate() {
    let lifter = Lifter::new("Hexagon:LE:32:default");
    // r1:0 = decbin(r3:2,r5:4)
    let ops = lifter.lift(&0xc1c2_c4c0u32.to_le_bytes(), false);
    let value = lifter.call(&ops, "decbin").expect("decbin");
    let predicate = lifter
        .call(&ops, "decbinPredicate")
        .unwrap_or_else(|| panic!("decbin does not compute P0: {ops:?}"));
    assert_eq!(value.inputs[1..], predicate.inputs[1..]);
    assert!(lifter.writes(&ops, "P0"), "P0 is not written: {ops:?}");
}

#[test]
fn sparc_vis_alignment_and_packing_use_the_graphics_status_register() {
    let lifter = Lifter::new("sparc:BE:64:default");
    for (word, asm) in [
        (0x95b2_0309u32, "alignaddr %o0,%o1,%o2"),
        (0x95b2_0349, "alignaddrl %o0,%o1,%o2"),
        (0x81b2_0309, "alignaddr %o0,%o1,%g0"),
    ] {
        let ops = lifter.lift(&word.to_be_bytes(), false);
        assert!(lifter.writes(&ops, "GSR"), "{asm} sets GSR.align: {ops:?}");
    }
    for (word, asm) in [
        (0x89b0_0902u32, "faligndata %f0,%f2,%f4"),
        (0x85b0_0760, "fpack16 %f0,%f2"),
        (0x89b0_0742, "fpack32 %f0,%f2,%f4"),
        (0x85b0_07a0, "fpackfix %f0,%f2"),
    ] {
        let ops = lifter.lift(&word.to_be_bytes(), false);
        assert!(lifter.reads(&ops, "GSR"), "{asm} reads GSR: {ops:?}");
    }
}

#[test]
fn sparc_vis_pixel_distance_accumulates_into_its_destination() {
    let lifter = Lifter::new("sparc:BE:64:default");
    // pdist %f0,%f2,%f4
    let ops = lifter.lift(&0x89b0_07c2u32.to_be_bytes(), false);
    let call = lifter.call(&ops, "pdist").expect("pdist");
    assert!(
        call.inputs[1..].iter().any(|v| lifter.is(v, "fd4")),
        "pdist adds to %f4: {ops:?}"
    );
    assert!(lifter.writes(&ops, "fd4"), "{ops:?}");
}

#[test]
fn sparc_vis_edge_instructions_set_the_condition_codes() {
    let lifter = Lifter::new("sparc:BE:64:default");
    for (word, asm) in [
        (0x95b2_0009u32, "edge8 %o0,%o1,%o2"),
        (0x95b2_0049, "edge8l %o0,%o1,%o2"),
        (0x95b2_0089, "edge16 %o0,%o1,%o2"),
        (0x95b2_0149, "edge32l %o0,%o1,%o2"),
    ] {
        let ops = lifter.lift(&word.to_be_bytes(), false);
        for flag in [
            "x_nf", "x_zf", "x_vf", "x_cf", "i_nf", "i_zf", "i_vf", "i_cf",
        ] {
            assert!(lifter.writes(&ops, flag), "{asm} sets {flag}: {ops:?}");
        }
    }
}

/// `%g0` reads as zero and discards what is written to it.
#[test]
fn sparc_vis_writes_of_an_integer_register_to_g0_are_discarded() {
    let lifter = Lifter::new("sparc:BE:64:default");
    // The instruction with %g0 as its destination, and the same one with %o2.
    for (to_g0, to_o2, asm) in [
        (0x81b2_4300u32, 0x95b2_4300u32, "alignaddr %o1,%g0"),
        (0x81b2_4340, 0x95b2_4340, "alignaddrl %o1,%g0"),
        (0x81b2_0009, 0x95b2_0009, "edge8 %o0,%o1"),
        (0x81b2_0049, 0x95b2_0049, "edge8l %o0,%o1"),
        (0x81b2_0089, 0x95b2_0089, "edge16 %o0,%o1"),
        (0x81b2_00c9, 0x95b2_00c9, "edge16l %o0,%o1"),
        (0x81b2_0109, 0x95b2_0109, "edge32 %o0,%o1"),
        (0x81b2_0149, 0x95b2_0149, "edge32l %o0,%o1"),
        (0x81b2_0209, 0x95b2_0209, "array8 %o0,%o1"),
        (0x81b2_0249, 0x95b2_0249, "array16 %o0,%o1"),
        (0x81b2_0289, 0x95b2_0289, "array32 %o0,%o1"),
        (0x81b0_0402, 0x95b0_0402, "fcmple16 %f0,%f2"),
        (0x81b0_0442, 0x95b0_0442, "fcmpne16 %f0,%f2"),
        (0x81b0_0482, 0x95b0_0482, "fcmple32 %f0,%f2"),
        (0x81b0_04c2, 0x95b0_04c2, "fcmpne32 %f0,%f2"),
        (0x81b0_0502, 0x95b0_0502, "fcmpgt16 %f0,%f2"),
        (0x81b0_0542, 0x95b0_0542, "fcmpeq16 %f0,%f2"),
        (0x81b0_0582, 0x95b0_0582, "fcmpgt32 %f0,%f2"),
        (0x81b0_05c2, 0x95b0_05c2, "fcmpeq32 %f0,%f2"),
    ] {
        let ops = lifter.lift(&to_g0.to_be_bytes(), false);
        assert!(!lifter.writes(&ops, "g0"), "{asm},%g0 writes %g0: {ops:?}");
        let ops = lifter.lift(&to_o2.to_be_bytes(), false);
        assert!(lifter.writes(&ops, "o2"), "{asm},%o2: {ops:?}");
    }
}

#[test]
fn micromips_exception_returns_leave_through_their_exception_pc() {
    for language in ["MIPS:BE:32:R6", "MIPS:BE:64:micro"] {
        let lifter = Lifter::new(language);
        for (code, asm, epc) in [
            ([0x00, 0x00, 0xf3, 0x7c], "eret", "EPC"),
            ([0x00, 0x01, 0xf3, 0x7c], "eretnc", "EPC"),
            ([0x00, 0x00, 0xe3, 0x7c], "deret", "DEPC"),
        ] {
            let ops = lifter.lift(&code, true);
            assert!(
                ops.iter().any(|op| op.opcode == PcodeOpcode::Return),
                "{language} {asm} does not leave: {ops:?}"
            );
            assert!(lifter.reads(&ops, epc), "{language} {asm}: {ops:?}");
        }
    }
}
