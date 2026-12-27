//! A SLEIGH constructor whose body is `unimpl` has no p-code semantics. It
//! must not lift as an instruction that does nothing; a `{}` body is one that
//! does nothing by definition and keeps lifting to zero ops. Disassembly only
//! needs the constructor's display and keeps decoding both.

use fission_sleigh::runtime::RuntimeSleighFrontend;

/// AArch64 `NotYetImplemented_UNK1` (`b_0031=0xe7ffdeff`, `unimpl` in
/// AARCH64instructions.sinc).
const A64_UNIMPL: [u8; 4] = [0xff, 0xde, 0xff, 0xe7];
/// AArch64 `nop`, an empty `{ }` body in AARCH64base.sinc.
const A64_NOP: [u8; 4] = [0x1f, 0x20, 0x03, 0xd5];
/// AArch64 `ret`.
const A64_RET: [u8; 4] = [0xc0, 0x03, 0x5f, 0xd6];

fn frontend(language: &str) -> RuntimeSleighFrontend {
    RuntimeSleighFrontend::new_for_language(language).expect(language)
}

#[track_caller]
fn assert_unimpl_error<T: std::fmt::Debug>(result: anyhow::Result<T>, address: u64) {
    let err = match result {
        Ok(value) => panic!("an unimpl constructor lifted successfully: {value:?}"),
        Err(err) => format!("{err:#}"),
    };
    assert!(err.contains("unimpl"), "{err}");
    assert!(err.contains(&format!("0x{address:x}")), "{err}");
}

#[test]
fn an_unimpl_constructor_is_a_lift_error_not_an_empty_instruction() {
    let frontend = frontend("AARCH64:LE:64:v8A");
    assert_unimpl_error(frontend.decode_and_lift(&A64_UNIMPL, 0x1000), 0x1000);
    assert_unimpl_error(
        frontend.decode_instruction_and_lift_with_context_override(&A64_UNIMPL, 0x1000, None),
        0x1000,
    );
    assert_unimpl_error(
        frontend.decode_and_lift_in_window_with_context_override(
            &A64_UNIMPL,
            0x1000,
            &A64_UNIMPL,
            0x1000,
            None,
        ),
        0x1000,
    );
}

#[test]
fn riscv_vector_unimpl_constructors_are_lift_errors() {
    let frontend = frontend("RISCV:LE:64:default");
    for bytes in [
        [0x07, 0x64, 0x05, 0x02], // vle32.v v8,(a0)
        [0xd7, 0x34, 0x00, 0x5e], // vmv.v.i v9,0
        [0xd7, 0xa4, 0x84, 0x02], // vredsum.vs v9,v8,v9
        [0x57, 0x23, 0x90, 0x42], // vmv.x.s t1,v9
    ] {
        assert_unimpl_error(frontend.decode_and_lift(&bytes, 0x1000), 0x1000);
    }
    // The vector configuration has a body, so it lifts, as does addw a2,a2,t1,
    // a scalar neighbour.
    for bytes in [
        [0xd7, 0xf2, 0x05, 0x0d], // vsetvli t0,a1,e32,m1,ta,ma
        [0x3b, 0x06, 0x66, 0x00], // addw a2,a2,t1
    ] {
        let ops = frontend.decode_and_lift(&bytes, 0x1000).expect("lifts");
        assert!(!ops.is_empty());
    }
}

#[test]
fn a_function_reaching_an_unimpl_instruction_does_not_lift() {
    let frontend = frontend("AARCH64:LE:64:v8A");
    let code = [A64_NOP, A64_UNIMPL, A64_RET].concat();
    let err = frontend
        .lift_raw_pcode_function(&code, 0x1000)
        .map(|function| function.blocks.len());
    assert_unimpl_error(err, 0x1004);
}

#[test]
fn an_empty_body_constructor_still_lifts_to_no_ops() {
    let frontend = frontend("AARCH64:LE:64:v8A");
    let (ops, length) = frontend
        .decode_and_lift_with_len(&A64_NOP, 0x1000)
        .expect("nop lifts");
    assert_eq!(length, 4);
    assert!(ops.is_empty(), "{ops:?}");
    let code = [A64_NOP, A64_RET].concat();
    frontend
        .lift_raw_pcode_function(&code, 0x1000)
        .expect("nop; ret lifts");
}

#[test]
fn disassembly_still_decodes_an_unimpl_instruction() {
    let frontend = frontend("AARCH64:LE:64:v8A");
    let code = [A64_UNIMPL, A64_RET].concat();
    let instructions = frontend.decode_window(&code, 0x1000, 2).expect("disasm");
    assert_eq!(instructions.len(), 2);
    assert_eq!(instructions[0].length, 4);
}
