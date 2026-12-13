use super::unrolled_remainder_loop::lift_x86_64;
use super::*;

const BASE: u64 = 0x1_4000_1000;

/// The flag `__scrt_common_main_seh` keeps in `sil` across calls (MSVC x64):
/// `rsi` is saved into the caller's home area before the frame exists, the
/// low byte is cleared, a call runs, one arm sets it while the other makes a
/// call, and after the join and another call it guards a fourth call.
fn byte_flag_in_saved_register(save_rsi: bool) -> Vec<u8> {
    let mut code = Vec::new();
    if save_rsi {
        code.extend_from_slice(&[0x48, 0x89, 0x74, 0x24, 0x10]); // mov [rsp+0x10], rsi
    } else {
        code.extend_from_slice(&[0x90; 5]);
    }
    code.extend_from_slice(&[
        0x57, // push rdi
        0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
        0x40, 0x32, 0xf6, // xor sil, sil
        0xe8, 0x00, 0x10, 0x00, 0x00, // call a
        0x85, 0xc0, // test eax, eax
        0x75, 0x07, // jnz set
        0xe8, 0x00, 0x20, 0x00, 0x00, // call b
        0xeb, 0x03, // jmp join
        0x40, 0xb6, 0x01, // set: mov sil, 1
        0xe8, 0x00, 0x30, 0x00, 0x00, // join: call c
        0x40, 0x84, 0xf6, // test sil, sil
        0x75, 0x05, // jnz skip
        0xe8, 0x00, 0x40, 0x00, 0x00, // call d
        0x31, 0xc0, // skip: xor eax, eax
        0x48, 0x83, 0xc4, 0x20, // add rsp, 0x20
        0x5f, // pop rdi
    ]);
    if save_rsi {
        code.extend_from_slice(&[0x48, 0x8b, 0x74, 0x24, 0x10]); // mov rsi, [rsp+0x10]
    } else {
        code.extend_from_slice(&[0x90; 5]);
    }
    code.push(0xc3); // ret
    code
}

fn render(code: &[u8]) -> String {
    let pcode = lift_x86_64(code, BASE);
    let options = preview_options_win64();
    render_mlil_preview(&pcode, "main_seh", BASE, &options).expect("renders")
}

/// `xVarN` renumbered by first appearance: the save consumes temp numbers.
fn canonical_temps(code: &str) -> String {
    let mut names = Vec::<String>::new();
    let mut out = String::new();
    let mut rest = code;
    while let Some(at) = rest.find("xVar") {
        out.push_str(&rest[..at]);
        let digits = rest[at + 4..]
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len() - at - 4);
        let name = &rest[at..at + 4 + digits];
        let index = match names.iter().position(|seen| seen == name) {
            Some(index) => index,
            None => {
                names.push(name.to_string());
                names.len() - 1
            }
        };
        out.push_str(&format!("t{index}"));
        rest = &rest[at + 4 + digits..];
    }
    out.push_str(rest);
    out
}

/// #2125 C: the home-area save read the entry value of all of `rsi`, so the
/// `sil` piece looked like it carried a caller value in and was refused by the
/// SSA plan. The legacy lookup then printed `if (!rsi)` with `rsi` never
/// assigned, while the two writes that reach it were emitted under temps and
/// deleted as dead. Saving and restoring a preserved register is ABI
/// scaffolding: it must not change what the body computes.
#[test]
fn a_byte_flag_in_a_register_saved_to_the_home_area_keeps_its_definitions() {
    let unsaved = render(&byte_flag_in_saved_register(false));
    let saved = render(&byte_flag_in_saved_register(true));
    assert!(
        super::unrolled_remainder_loop::locals_never_assigned(&saved).is_empty(),
        "{saved}"
    );
    assert_eq!(canonical_temps(&saved), canonical_temps(&unsaved));
}
