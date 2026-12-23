//! A 64-bit constant zero-extended into a 128-bit register stays
//! zero-extended in the printed C: `-1` in a 128-bit variable is all ones.

use std::process::Command;

fn decompile_x86_64(test: &str, code: &[u8]) -> String {
    let dir = std::env::temp_dir().join(format!("fission-wide-{}-{test}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let blob = dir.join("blob.bin");
    std::fs::write(&blob, code).expect("write blob");
    let out = Command::new(env!("CARGO_BIN_EXE_fission_cli"))
        .args(["--language", "x86:LE:64:default", "--base", "0x400000"])
        .arg("decomp")
        .arg(&blob)
        .args(["--addr", "0x400000", "--no-db"])
        .current_dir(&dir)
        .output()
        .expect("run fission_cli");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `mov rax, -1; movq xmm0, rax`, then `movups [rdi], xmm0` once or in a
/// `rcx`-counted loop.
#[test]
fn a_zero_extended_all_ones_register_is_not_spelled_as_minus_one() {
    const MOV_RAX_ALL_ONES: &[u8] = &[0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff];
    const MOVQ_XMM0_RAX: &[u8] = &[0x66, 0x48, 0x0f, 0x6e, 0xc0];
    const MOV_AT_RSI_RAX: &[u8] = &[0x48, 0x89, 0x06];
    // `mov [rsp-8], rax; movq xmm0, qword ptr [rsp-8]`
    const THROUGH_THE_STACK: &[u8] = &[
        0x48, 0x89, 0x44, 0x24, 0xf8, 0xf3, 0x0f, 0x7e, 0x44, 0x24, 0xf8,
    ];
    const MOVUPS_AT_RDI_XMM0: &[u8] = &[0x0f, 0x11, 0x07];
    const ADD_RDI_16: &[u8] = &[0x48, 0x83, 0xc7, 0x10];
    const DEC_RCX: &[u8] = &[0x48, 0xff, 0xc9];
    const RET: &[u8] = &[0xc3];
    let jnz_back = |bytes: u8| [0x75, bytes.wrapping_neg()];

    let store_loop: &[&[u8]] = &[MOVUPS_AT_RDI_XMM0, ADD_RDI_16, DEC_RCX];
    let straight = [MOV_RAX_ALL_ONES, MOVQ_XMM0_RAX, MOVUPS_AT_RDI_XMM0, RET].concat();
    let looped = [
        &[MOV_RAX_ALL_ONES, MOVQ_XMM0_RAX][..],
        store_loop,
        &[&jnz_back(12), RET],
    ]
    .concat()
    .concat();
    let looped_with_rax_read = [
        &[MOV_RAX_ALL_ONES, MOVQ_XMM0_RAX, MOV_AT_RSI_RAX][..],
        store_loop,
        &[&jnz_back(12), RET],
    ]
    .concat()
    .concat();
    let spilled = [
        &[MOV_RAX_ALL_ONES, THROUGH_THE_STACK][..],
        store_loop,
        &[&jnz_back(12), RET],
    ]
    .concat()
    .concat();
    let extended_inside_loop = [
        &[MOV_RAX_ALL_ONES, MOVQ_XMM0_RAX][..],
        store_loop,
        &[&jnz_back(17), RET],
    ]
    .concat()
    .concat();

    const CONSTANT: &str = "(unsigned __int128)0xffffffffffffffffULL;";
    for (name, code, assignment) in [
        ("straight", straight, format!("*rdi = {CONSTANT}")),
        ("looped", looped, format!("xVar1 = {CONSTANT}")),
        (
            "looped_with_rax_read",
            looped_with_rax_read,
            format!("xVar1 = {CONSTANT}"),
        ),
        ("spilled", spilled, format!("xVar1 = {CONSTANT}")),
        // Widened from the 64-bit variable, which C zero-extends.
        (
            "extended_inside_loop",
            extended_inside_loop,
            "*rdi = (unsigned __int128)xVar0;".to_string(),
        ),
    ] {
        let code = decompile_x86_64(name, &code);
        assert!(code.contains(&assignment), "{name}: {code}");
    }
}
