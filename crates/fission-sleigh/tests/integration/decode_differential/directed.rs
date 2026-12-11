//! Directed cases: hand-checked encodings, mostly direct branches and calls
//! (whose targets random bytes rarely reach) and a few invalid encodings.
//! Several are the encodings this crate's own tests already pin
//! (`word_addressed_branch_targets.rs`, `runtime/tests.rs`); the encodings
//! and their targets were checked against the architecture manuals.

pub fn cases(isa: &str) -> &'static [&'static str] {
    match isa {
        "x86_64" => &[
            "4889c8",       // mov rax, rcx
            "eb05",         // jmp rel8
            "75fe",         // jne rel8 (to itself)
            "e3fe",         // jrcxz
            "e200",         // loop
            "e800010000",   // call rel32
            "e9fbffffff",   // jmp rel32 (backwards)
            "0f8400000000", // je rel32
            "ffe0",         // jmp rax
            "ff2510000000", // jmp [rip+16]
            "c3",           // ret
            "0f0b",         // ud2
            "0f05",         // syscall
            "f30f1efa",     // endbr64
            "660f1f440000", // nop word [rax+rax]
            "c5f877",       // vzeroupper
            "62f17c4858c1", // vaddps zmm0, zmm0, zmm1
            "f00100",       // lock add [rax], eax
            "06",           // push es: invalid in 64-bit mode
            "d6",           // salc: invalid in 64-bit mode
            "ffff",         // invalid
        ],
        "i386" => &[
            "89c8",       // mov eax, ecx
            "e800000000", // call rel32
            "75fe",       // jne rel8
            "e300",       // jecxz
            "e9fbffffff", // jmp rel32
            "06",         // push es
            "cd80",       // int 0x80
            "0fa2",       // cpuid
            "ffe0",       // jmp eax
            "c3",         // ret
            "ffff",       // invalid
        ],
        "aarch64" => &[
            "02000014", // b +8
            "02000094", // bl +8
            "ffffff17", // b -4
            "400000b4", // cbz x0, +8
            "41000054", // b.ne +8
            "40001836", // tbz w0, #3, +8
            "000080d2", // mov x0, #0
            "c0035fd6", // ret
            "00001fd6", // br x0
            "1f2003d5", // nop
            "00000000", // udf #0
            "ffffffff", // invalid
        ],
        "armv7" => &[
            "000000ea", // b +8 (PC+8)
            "feffffeb", // bl to itself
            "010000fa", // blx +4 (to Thumb)
            "0000000a", // beq
            "1eff2fe1", // bx lr
            "0000a0e1", // mov r0, r0
            "f000f0e7", // udf
            "ffffffff", // undefined
        ],
        "thumbv7" => &[
            "00e0",     // b.n +4
            "fee7",     // b.n to itself
            "00d0",     // beq.n
            "08b1",     // cbz r0
            "00f000f8", // bl
            "00f000b8", // b.w
            "00f000e8", // blx (to ARM, from Align(PC, 4))
            "7047",     // bx lr
            "00bf",     // nop
            "08bf",     // it eq
            "4cf6cd41", // movw r1, #0xcccd (runtime/tests.rs)
            "b0b5",     // push {r4, r5, r7, lr}
            "ffde",     // udf #255
        ],
        "mips32be" => &[
            "10850002", // beq a0, a1
            "1000ffff", // b to itself
            "08000004", // j
            "0c000004", // jal
            "04110002", // bal
            "03e00008", // jr ra
            "00000000", // nop
            "3c085eed", // lui t0, 0x5eed
            "ffffffff", // invalid
        ],
        "mips32le" => &[
            "02008510", // beq a0, a1
            "ffff0010", // b to itself
            "04000008", // j
            "0400000c", // jal
            "02001104", // bal
            "0800e003", // jr ra
            "00000000", // nop
            "ed5e083c", // lui t0, 0x5eed
            "ffffffff", // invalid
        ],
        "riscv64" => &[
            "6f008000", // j +8
            "ef008000", // jal ra, +8
            "6ff0dfff", // j -4
            "6304b500", // beq a0, a1, +8
            "67800000", // ret
            "13000000", // nop
            "21a0",     // c.j +8
            "01c1",     // c.beqz a0, +0
            "8280",     // c.jr ra (ret)
            "0100",     // c.nop
            "ffff",     // invalid
        ],
        "ppc64be" => &[
            "48000008", // b +8
            "48000009", // bl +8
            "4bfffffc", // b -4
            "48000102", // ba 0x100
            "41820008", // beq +8
            "4200fff8", // bdnz -8
            "4e800020", // blr
            "60000000", // nop
            "7c0802a6", // mflr r0
            "00000000", // invalid
        ],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use crate::decode_differential::isa::ISAS;

    #[test]
    fn every_isa_has_directed_cases_that_fit_it() {
        for isa in ISAS {
            let cases = super::cases(isa.name);
            assert!(!cases.is_empty(), "{}", isa.name);
            for hex in cases {
                let bytes: Vec<u8> = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                    .collect();
                assert!(isa.accepts_case(&bytes), "{} {hex}", isa.name);
            }
        }
    }
}
