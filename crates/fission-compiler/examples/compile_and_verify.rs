//! Runnable public-API example for `fission-compiler` (COMP-01).

use fission_compiler::{
    Compiler, InterpreterBackend, SemanticContract, compile_c_to_ir, execute_pcode,
    prove_equivalent_functions,
};

fn main() {
    let source = r#"
uint64_t mul5(uint64_t x) {
    return x * 5ull;
}
uint64_t mul5_lea(uint64_t x) {
    return x + (x << 2ull);
}
"#;
    let out = Compiler::new()
        .compile_c("demo.c", source, &InterpreterBackend)
        .expect("compile demo.c");

    println!(
        "mul5(7) = {:?}",
        execute_pcode(&out.pcode, "mul5", &[7], 10_000)
    );
    let ir = compile_c_to_ir("demo.c", source, SemanticContract::default()).expect("ir");
    let check = prove_equivalent_functions(&ir.functions[0], &ir.functions[1]);
    println!("V3 solver check: {:?}", check);
}
