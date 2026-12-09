use super::unrolled_remainder_loop::lift_x86_64;
use super::*;

/// `check_key` from `docs/assets/demo/crackme.c` as `zig cc -O1` emits it
/// (x86-64): the index lives in RAX and the accumulator in RSI, each written
/// whole by every instruction that writes it (`xor eax, eax` zero-extends;
/// `add rax, 1`; `movzx esi, dl; or rsi, r8`). The function also reads RAX
/// as EAX (`cmp eax, 8`) and writes AL (`setz al`), so scalar SSA splits RAX
/// into the lanes `[0,1)`, `[1,4)`, `[4,8)` and RSI into `[0,4)`, `[4,8)`.
const CHECK_KEY_O1: [u8; 96] = [
    0x55, // push rbp
    0x48, 0x89, 0xe5, // mov rbp, rsp
    0x0f, 0xb6, 0x17, // movzx edx, byte [rdi]
    0x84, 0xd2, // test dl, dl
    0x74, 0x51, // jz ret0
    0xb1, 0x5a, // mov cl, 0x5a
    0x31, 0xc0, // xor eax, eax
    0x31, 0xf6, // xor esi, esi
    0x66, 0x2e, 0x0f, 0x1f, 0x84, 0x00, 0x00, 0x00, 0x00, 0x00, // nop
    0x0f, 0x1f, 0x44, 0x00, 0x00, // nop
    0x49, 0x89, 0xf0, // loop: mov r8, rsi
    0x49, 0xc1, 0xe0, 0x08, // shl r8, 8
    0x30, 0xca, // xor dl, cl
    0x0f, 0xb6, 0xf2, // movzx esi, dl
    0x4c, 0x09, 0xc6, // or rsi, r8
    0x0f, 0xb6, 0x54, 0x07, 0x01, // movzx edx, byte [rdi + rax + 1]
    0x48, 0x83, 0xc0, 0x01, // add rax, 1
    0x80, 0xc1, 0x0d, // add cl, 0xd
    0x84, 0xd2, // test dl, dl
    0x75, 0xe1, // jnz loop
    0x83, 0xf8, 0x08, // cmp eax, 8
    0x0f, 0x94, 0xc0, // setz al
    0x48, 0xb9, 0xd1, 0x9b, 0xe8, 0xfc, 0xb2, 0x02, 0x54, 0x28, // mov rcx, 0x285402b2fce89bd1
    0x48, 0x39, 0xce, // cmp rsi, rcx
    0x0f, 0x94, 0xc1, // setz cl
    0x20, 0xc1, // and cl, al
    0x0f, 0xb6, 0xc1, // movzx eax, cl
    0x5d, // pop rbp
    0xc3, // ret
    0x31, 0xc0, // ret0: xor eax, eax
    0x5d, // pop rbp
    0xc3, // ret
];

fn render_check_key() -> String {
    let pcode = lift_x86_64(&CHECK_KEY_O1, 0x1560);
    let mut options = preview_options_for(CallingConvention::SystemVAmd64);
    options.image_base = 0;
    render_mlil_preview(&pcode, "check_key", 0x1560, &options).expect("renders")
}

/// A register range every write covers whole is one variable: the loop
/// index and the accumulator are not printed as lanes that each read glues
/// back together (`a | (b % 16777216) << 8 | c << 32`) and each write splits
/// again (`b = (uint)(x >> 32)`).
#[test]
fn registers_written_only_whole_are_not_split_into_lanes() {
    let code = render_check_key();
    for lane_glue in ["<< 32", ">> 32", "% 16777216"] {
        assert!(
            !code.contains(lane_glue),
            "lane reassembly `{lane_glue}` in\n{code}"
        );
    }
    let undefined = super::unrolled_remainder_loop::locals_never_assigned(&code);
    assert!(
        undefined.is_empty(),
        "locals read but never assigned: {undefined:?}\n{code}"
    );
}
