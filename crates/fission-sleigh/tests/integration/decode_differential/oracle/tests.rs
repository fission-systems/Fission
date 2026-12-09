//! The parsers against fixed tool output.
//!
//! Each fixture is the output of the harness's own input format (the
//! `llvm_input` blocks, the `objdump_image` slots at 0x10000), recorded
//! from llvm-mc 22.1.8 and GNU objdump 2.47 (the CI pins LLVM 18.1.3 and
//! binutils 2.42, which print these lines the same way; a format change
//! there fails the real run loudly, not silently: see `split_blocks`).
//! Runs of filler nops in the x86 objdump output are cut to the first one,
//! which is all a length needs.

use super::*;
use crate::decode_differential::isa::by_name;

#[derive(Debug, PartialEq)]
enum E {
    Invalid,
    /// length, target, mnemonic
    Valid(usize, Option<u64>, String),
    Unknown,
}

fn valid(len: usize, target: Option<u64>, mnemonic: &str) -> E {
    E::Valid(len, target, mnemonic.to_string())
}

fn shape(answer: &Answer) -> E {
    match answer {
        Answer::Invalid => E::Invalid,
        Answer::Valid {
            len,
            target,
            mnemonic,
            ..
        } => E::Valid(*len, *target, mnemonic.clone()),
        Answer::Unknown(_) | Answer::Panic(_) => E::Unknown,
    }
}

fn cases(isa: &Isa, hex: &[&str]) -> Vec<Case> {
    hex.iter()
        .enumerate()
        .map(|(i, h)| Case {
            id: format!("t:{i}"),
            bytes: (0..h.len())
                .step_by(2)
                .map(|j| u8::from_str_radix(&h[j..j + 2], 16).unwrap())
                .collect(),
            address: 0x10000 + (i * isa.slot) as u64,
        })
        .collect()
}

/// The answers parsed from recorded llvm-mc output: the marker is the
/// output's last three lines (every block ends with one).
fn llvm(isa: &Isa, cases: &[Case], stdout: &str) -> Vec<E> {
    let (_, expected) = llvm_input(isa, cases);
    let lines = llvm_lines(isa, stdout);
    let marker = lines[lines.len() - 3..].to_vec();
    let blocks = split_blocks(&lines, &marker, isa.marker_flush_count, expected).expect("split");
    llvm_answers(isa, cases, &blocks)
        .iter()
        .map(shape)
        .collect()
}

fn objdump(isa: &Isa, cases: &[Case], stdout: &str) -> Vec<E> {
    objdump_answers(isa, cases, &objdump_lines(stdout))
        .iter()
        .map(shape)
        .collect()
}

const X86_MARKER_OUT: &str = "\tmovl\t$1592652117, %eax               # imm = 0x5EEDF155\n\
\tmovl\t$195948557, %ecx                # imm = 0xBADF00D\n\
\tmovl\t$4009738241, %edx               # imm = 0xEEFFC001\n";

#[test]
fn x86_64_llvm_mc_and_objdump() {
    let isa = by_name("x86_64").unwrap();
    let cases = cases(isa, &["eb05", "f00100", "ffff", "0f0b90", "e800010000"]);
    let (input, blocks) = llvm_input(isa, &cases);
    assert_eq!(blocks, 2 + 3 + 2 + 3 + 5);
    assert!(input.starts_with(
        "[0xeb]\n[0xb8 0x55 0xf1 0xed 0x5e 0xb9 0x0d 0xf0 0xad 0x0b 0xba 0x01 0xc0 0xff 0xee]\n[0xeb 0x05]\n"
    ));
    // Blocks, in order: eb | eb05 | f0 | f001 | f00100 | ff | ffff | 0f |
    // 0f0b | 0f0b90 | e8 | e800 | e80001 | e8000100 | e800010000. A lone
    // `lock` (f0, and f0 01 whose 01 is incomplete) is not an instruction.
    let m = X86_MARKER_OUT;
    let stdout = [
        m,
        "\tjmp\t5\n",
        m,
        "\tlock\n",
        m,
        "\tlock\n",
        m,
        "\tlock\n\taddl\t%eax, (%rax)\n",
        m,
        m,
        m,
        m,
        "\tud2\n",
        m,
        "\tud2\n\tnop\n",
        m,
        m,
        m,
        m,
        m,
        "\tcallq\t256\n",
        m,
    ]
    .concat();
    assert_eq!(
        llvm(isa, &cases, &stdout),
        [
            valid(2, Some(0x10007), "jmp"),
            valid(3, None, "addl"),
            E::Invalid,
            valid(2, None, "ud2"),
            valid(5, Some(0x10185), "callq"),
        ]
    );

    let stdout = "\n\
x.bin:     file format binary\n\
\n\
Disassembly of section .data:\n\
\n\
0000000000010000 <.data>:\n\
   10000:\teb 05                                           \tjmp    0x10007\n\
   10002:\t90                                              \tnop\n\
   10020:\tf0 01 00                                        \tlock add %eax,(%rax)\n\
   10023:\t90                                              \tnop\n\
   10040:\tff                                              \t(bad)\n\
   10041:\tff 90 90 90 90 90                               \tcall   *-0x6f6f6f70(%rax)\n\
   10047:\t90                                              \tnop\n\
   10060:\t0f 0b                                           \tud2\n\
   10062:\t90                                              \tnop\n\
   10080:\te8 00 01 00 00                                  \tcall   0x10185\n\
   10085:\t90                                              \tnop\n\
   100a0:\tb8 55 f1 ed 5e                                  \tmov    $0x5eedf155,%eax\n";
    assert_eq!(
        objdump(isa, &cases, stdout),
        [
            valid(2, Some(0x10007), "jmp"),
            valid(3, None, "add"),
            E::Invalid,
            valid(2, None, "ud2"),
            valid(5, Some(0x10185), "call"),
        ]
    );
}

#[test]
fn x86_objdump_lone_prefixes_and_overruns() {
    let isa = by_name("x86_64").unwrap();
    let cases = cases(isa, &["40f0", "e8", "4efc", "40", "8e30"]);
    // objdump's listing format (`-b binary -m i386:x86-64`); the `rex.WRX`
    // and `%?` lines are the shapes the CI's first run (2.42) printed.
    let stdout = "   10000:\t40                                              \trex\n\
   10001:\tf0 90                                           \tlock nop\n\
   10003:\t90                                              \tnop\n\
   10020:\te8 90 90 90 90                                  \tcall   0x90919095\n\
   10025:\t90                                              \tnop\n\
   10040:\t4e                                              \trex.WRX\n\
   10041:\tfc                                              \tcld\n\
   10042:\t90                                              \tnop\n\
   10060:\t40                                              \trex\n\
   10061:\t90                                              \tnop\n\
   10080:\t8e 30                                           \tmov    (%rax),%?\n\
   10082:\t90                                              \tnop\n";
    assert_eq!(
        objdump(isa, &cases, stdout),
        [
            // The REX joins `lock nop`, which runs past the case's 2 bytes.
            E::Invalid,
            // `e8` alone is a truncated call: objdump reads the filler as
            // its operand, so it runs past the case's one byte.
            E::Invalid,
            // An unused REX is part of the instruction after it.
            valid(2, None, "cld"),
            // A prefix and then nothing of the case: no answer.
            E::Unknown,
            // Segment register 6 does not exist.
            E::Invalid,
        ]
    );
}

#[test]
fn llvm_mc_prints_a_dangling_prefix_as_prefix_and_instruction() {
    let isa = by_name("x86_64").unwrap();
    let cases = cases(isa, &["6713d3"]);
    let marker = "\tmovl\t$3994899797, %eax\n\tmovl\t$195948557, %ecx\n\tmovl\t$4005609473, %edx\n";
    // Shaped after the CI's first run (LLVM 18.1.3), where `[0x67]` alone
    // printed `addr32\taddr32` and was taken for a 1-byte instruction:
    // `[0x67 0x13]` decodes to nothing, `[0x67 0x13 0xd3]` to `adcl` with
    // the prefix on its own line.
    let stdout = [
        "\taddr32\taddr32\n",
        marker,
        marker,
        "\taddr32\n\tadcl\t%ebx, %edx\n",
        marker,
    ]
    .concat();
    assert_eq!(llvm(isa, &cases, &stdout), [valid(3, None, "adcl")]);
}

#[test]
fn thumb_llvm_mc_and_objdump_with_an_it_block() {
    let isa = by_name("thumbv7").unwrap();
    let cases = cases(isa, &["08bf00bf", "00e0", "00f000f8", "ffffffff"]);
    let flush = "\tnop\n\tnop\n\tnop\n\tnop\n";
    let marker = "\tmovw\tr0, #24301\n\tmovw\tr1, #61781\n\tmovw\tr2, #4256\n";
    // The `it eq` opens an IT block: the first flush nop prints as `nopeq`.
    let stdout = [
        "\tit\teq\n\tnopeq\n\tnop\n\tnop\n\tnop\n",
        marker,
        "\tit\teq\n\tnopeq\n",
        flush,
        marker,
        "\tb\t#0\n",
        flush,
        marker,
        flush,
        marker,
        "\tbl\t#0\n",
        flush,
        marker,
        flush,
        marker,
        flush,
        marker,
    ]
    .concat();
    assert_eq!(
        llvm(isa, &cases, &stdout),
        [
            valid(2, None, "it"),
            valid(2, Some(0x10014), "b"),
            valid(4, Some(0x10024), "bl"),
            E::Invalid,
        ]
    );

    let stdout = "   10000:\tbf08      \tit\teq\n\
   10002:\tbf00      \tnopeq\n\
   10004:\tbf00      \tnop\n\
   10010:\te000      \tb.n\t0x10014\n\
   10012:\tbf00      \tnop\n\
   10020:\tf000 f800 \tbl\t0x10024\n\
   10024:\tbf00      \tnop\n\
   10030:\tffff ffff \t\t\t@ <UNDEFINED> instruction: 0xffffffff\n\
   10034:\tbf00      \tnop\n\
   10040:\tf645 60ed \tmovw\tr0, #24301\t@ 0x5eed\n";
    assert_eq!(
        objdump(isa, &cases, stdout),
        [
            valid(2, None, "it"),
            valid(2, Some(0x10014), "b.n"),
            valid(4, Some(0x10024), "bl"),
            E::Invalid,
        ]
    );
}

#[test]
fn fixed_width_isas() {
    // (isa, cases, llvm-mc lines per case (empty: invalid), marker lines,
    // objdump output, expected answers from llvm-mc and from objdump)
    struct Fixture {
        isa: &'static str,
        cases: &'static [&'static str],
        llvm: &'static [&'static str],
        marker: &'static str,
        objdump: &'static str,
        expected: &'static [(Option<(usize, Option<u64>)>, &'static str, &'static str)],
    }
    let fixtures = [
        Fixture {
            isa: "aarch64",
            cases: &["02000014", "ffffffff", "40001836"],
            llvm: &["\tb\t#8\n", "", "\ttbz\tw0, #3, #8\n"],
            marker: "\tmov\tx0, #24301                      // =0x5eed\n\
\tmov\tx1, #61781                      // =0xf155\n\
\tmov\tx2, #4256                       // =0x10a0\n",
            objdump: "   10000:\t14000002 \tb\t0x10008\n\
   10004:\tffffffff \t.inst\t0xffffffff ; undefined\n\
   10008:\t36180040 \ttbz\tw0, #3, 0x10010\n\
   1000c:\td28bdda0 \tmov\tx0, #0x5eed                \t// #24301\n",
            expected: &[
                (Some((4, Some(0x10008))), "b", "b"),
                (None, "", ""),
                (Some((4, Some(0x10010))), "tbz", "tbz"),
            ],
        },
        Fixture {
            isa: "armv7",
            cases: &["000000ea", "ffffffff", "010000fa"],
            llvm: &["\tb\t#0\n", "", "\tblx\t#4\n"],
            marker: "\tmovw\tr0, #24301\n\tmovw\tr1, #61781\n\tmovw\tr2, #4256\n",
            objdump: "   10000:\tea000000 \tb\t0x10008\n\
   10004:\tffffffff \t\t\t@ <UNDEFINED> instruction: 0xffffffff\n\
   10008:\tfa000001 \tblx\t0x10014\n\
   1000c:\te3050eed \tmovw\tr0, #24301\t@ 0x5eed\n",
            expected: &[
                (Some((4, Some(0x10008))), "b", "b"),
                (None, "", ""),
                (Some((4, Some(0x10014))), "blx", "blx"),
            ],
        },
        Fixture {
            isa: "mips32be",
            cases: &["10850002", "08000004", "ffffffff"],
            llvm: &["\tbeq\t$4, $5, 12\n", "\tj\t16\n", ""],
            marker: "\tlui\t$8, 24301\n\tlui\t$9, 61781\n\tlui\t$10, 4256\n",
            objdump: "   10000:\t10850002 \tbeq\ta0,a1,0x1000c\n\
   10004:\t08000004 \tj\t0x10\n\
   10008:\tffffffff \t.word\t0xffffffff\n\
   1000c:\t3c085eed \tlui\tt0,0x5eed\n",
            expected: &[
                (Some((4, Some(0x1000c))), "beq", "beq"),
                (Some((4, Some(0x10))), "j", "j"),
                (None, "", ""),
            ],
        },
        Fixture {
            isa: "ppc64be",
            cases: &["48000008", "48000102", "41820008", "00000000"],
            llvm: &["\tb .+8\n", "\tba 0x100\n", "\tbt\t2, .+8\n", ""],
            marker: "\tlis 3, 24301\n\tlis 4, -3755\n\tlis 5, 4256\n",
            objdump: "   10000:\t48 00 00 08 \tb       0x10008\n\
   10004:\t48 00 01 02 \tba      0x100\n\
   10008:\t41 82 00 08 \tbeq     0x10010\n\
   1000c:\t00 00 00 00 \t.long 0x0\n\
   10010:\t3c 60 5e ed \tlis     r3,24301\n",
            expected: &[
                (Some((4, Some(0x10008))), "b", "b"),
                (Some((4, Some(0x100))), "ba", "ba"),
                (Some((4, Some(0x10010))), "bt", "beq"),
                (None, "", ""),
            ],
        },
    ];
    for f in fixtures {
        let isa = by_name(f.isa).unwrap();
        let cases = cases(isa, f.cases);
        let stdout: String = f.llvm.iter().flat_map(|l| [*l, f.marker]).collect();
        let want_llvm: Vec<E> = f
            .expected
            .iter()
            .map(|(v, m, _)| match v {
                Some((len, target)) => valid(*len, *target, m),
                None => E::Invalid,
            })
            .collect();
        let want_objdump: Vec<E> = f
            .expected
            .iter()
            .map(|(v, _, m)| match v {
                Some((len, target)) => valid(*len, *target, m),
                None => E::Invalid,
            })
            .collect();
        assert_eq!(llvm(isa, &cases, &stdout), want_llvm, "{} llvm-mc", f.isa);
        assert_eq!(
            objdump(isa, &cases, f.objdump),
            want_objdump,
            "{} objdump",
            f.isa
        );
    }
}

#[test]
fn riscv_compressed_and_overrunning_encodings() {
    let isa = by_name("riscv64").unwrap();
    let cases = cases(isa, &["6f008000", "21a0", "ffff", "5700"]);
    let marker = "\tlui\tt0, 24301\n\tlui\tt1, 61781\n\tlui\tt2, 4256\n";
    // Blocks: 6f00 | 6f008000 | 21a0 | ffff | 5700.
    let stdout = [
        marker, "\tj\t8\n", marker, "\tj\t8\n", marker, marker, marker,
    ]
    .concat();
    assert_eq!(
        llvm(isa, &cases, &stdout),
        [
            valid(4, Some(0x10008), "j"),
            valid(2, Some(0x10018), "j"),
            E::Invalid,
            E::Invalid,
        ]
    );
    // `57 00` starts a 4-byte encoding: objdump reads the filler as its
    // second half, past the case's two bytes.
    let stdout = "   10000:\t0080006f          \tj\t0x10008\n\
   10004:\t0001                \tnop\n\
   10010:\ta021                \tj\t0x10018\n\
   10012:\t0001                \tnop\n\
   10020:\tffff                \t.insn\t2, 0xffff\n\
   10022:\t0001                \tnop\n\
   10030:\t00010057          \t.insn\t4, 0x00010057\n\
   10034:\t0001                \tnop\n\
   10040:\t05eed2b7          \tlui\tt0,0x5eed\n";
    assert_eq!(
        objdump(isa, &cases, stdout),
        [
            valid(4, Some(0x10008), "j"),
            valid(2, Some(0x10018), "j"),
            E::Invalid,
            E::Invalid,
        ]
    );
}

#[test]
fn output_that_cannot_be_matched_is_unknown_or_an_error() {
    let isa = by_name("aarch64").unwrap();
    let marker: Vec<String> = ["mov a", "mov b", "mov c"].map(String::from).to_vec();
    let lines: Vec<String> = ["b #8", "mov a", "mov b", "mov c", "b #4"]
        .map(String::from)
        .to_vec();
    // A trailing line no marker closes, or a block count that does not
    // match the input, is a harness failure.
    assert!(split_blocks(&lines, &marker, 0, 2).is_err());
    assert!(split_blocks(&lines[..4], &marker, 0, 2).is_err());
    assert_eq!(
        split_blocks(&lines[..4], &marker, 0, 1).unwrap(),
        [vec!["b #8".to_string()]]
    );

    // Two instructions in the shortest decodable prefix: not readable.
    let x86 = by_name("x86_64").unwrap();
    let case = cases(x86, &["9090"]);
    // (Made-up output: the one-byte prefix printed nothing.)
    let blocks = [vec![], vec!["nop".to_string(), "nop".to_string()]];
    assert_eq!(
        llvm_answers(x86, &case, &blocks)
            .iter()
            .map(shape)
            .collect::<Vec<_>>(),
        [E::Unknown]
    );

    // An objdump line missing at the case's address: desynchronised.
    let case = cases(isa, &["02000014"]);
    assert_eq!(
        objdump(isa, &case, "   10004:\t14000002 \tb\t0x1000c\n"),
        [E::Unknown]
    );
}

#[test]
fn llvm_stderr_is_checked() {
    let warning = "/tmp/x.txt:1:2: warning: invalid instruction encoding\n[0xff 0xff]\n ^\n\
/tmp/x.txt:9:2: warning: potentially undefined instruction encoding\n[0x00 0x00 0x10 0xe1]\n ^\n";
    assert_eq!(llvm_stderr_problem(warning), None);
    assert!(llvm_stderr_problem(
        "'+all' is not a recognized feature for this target (ignoring feature)\n"
    )
    .is_some());
    assert!(llvm_stderr_problem("/tmp/x.txt:3:1: error: invalid input token\n").is_some());
}

#[test]
fn objdump_image_puts_each_case_in_its_slot() {
    let isa = by_name("thumbv7").unwrap();
    let cases = cases(isa, &["00e0", "00f000f8"]);
    let image = objdump_image(isa, &cases);
    assert_eq!(image.len(), 2 * 16 + isa.marker.len());
    assert_eq!(&image[..4], &[0x00, 0xe0, 0x00, 0xbf]);
    assert_eq!(&image[16..22], &[0x00, 0xf0, 0x00, 0xf8, 0x00, 0xbf]);
    assert_eq!(&image[32..], isa.marker);
    let runs = slot_runs(isa, &cases);
    assert_eq!(runs.len(), 1);
}

/// objdump 2.42 aborts on an assertion for some AArch64 encodings. A fake
/// objdump that aborts whenever its image holds the byte 0xde (and prints an
/// empty listing otherwise) must cost only the case holding it.
#[cfg(unix)]
#[test]
fn an_objdump_crash_costs_only_the_case_that_causes_it() {
    use std::os::unix::fs::PermissionsExt;
    let isa = by_name("aarch64").unwrap();
    let scratch =
        std::env::temp_dir().join(format!("fission-decode-diff-crash-{}", std::process::id()));
    std::fs::create_dir_all(&scratch).unwrap();
    let fake = scratch.join("objdump");
    // The image is the last argument.
    std::fs::write(
        &fake,
        "#!/bin/sh\nfor f; do :; done\n\
         if LC_ALL=C grep -q \"$(printf '\\336')\" \"$f\"; then kill -ABRT $$; fi\nexit 0\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let tools = Tools {
        llvm_mc: PathBuf::new(),
        objdump: fake,
        scratch: scratch.clone(),
    };
    let cases = cases(
        isa,
        &["1f2003d5", "00000014", "deadbeef", "c0035fd6", "1f2003d5"],
    );
    let answers = run_objdump(&tools, isa, &cases);
    let _ = std::fs::remove_dir_all(&scratch);
    let answers = answers.expect("a crash is not a setup failure");
    assert_eq!(answers.len(), cases.len());
    for (i, answer) in answers.iter().enumerate() {
        let crashed =
            matches!(answer, Answer::Unknown(why) if why.starts_with("objdump gave no answer"));
        assert_eq!(crashed, i == 2, "case {i}: {answer}");
    }
}

/// llvm-mc 18.1.3 segfaults on some x86-64 byte strings. A fake llvm-mc
/// that segfaults whenever its input holds the byte 0xde, and otherwise
/// prints the marker's three lines for each marker block (every other
/// block decodes to nothing), must cost only the case holding it.
#[cfg(unix)]
#[test]
fn an_llvm_mc_crash_costs_only_the_case_that_causes_it() {
    use std::os::unix::fs::PermissionsExt;
    let isa = by_name("aarch64").unwrap();
    let scratch = std::env::temp_dir().join(format!(
        "fission-decode-diff-llvm-crash-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&scratch).unwrap();
    let fake = scratch.join("llvm-mc");
    let marker = block(&marker_bytes(isa));
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\nfor f; do :; done\n\
             if grep -q 0xde \"$f\"; then kill -SEGV $$; fi\n\
             while IFS= read -r line; do\n\
             if [ \"$line\" = '{}' ]; then printf '\\tm1\\n\\tm2\\n\\tm3\\n'; fi\n\
             done < \"$f\"\n",
            marker.trim_end()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let tools = Tools {
        llvm_mc: fake,
        objdump: PathBuf::new(),
        scratch: scratch.clone(),
    };
    let cases = cases(
        isa,
        &["1f2003d5", "00000014", "deadbeef", "c0035fd6", "1f2003d5"],
    );
    let answers = run_llvm(&tools, isa, &cases);
    let _ = std::fs::remove_dir_all(&scratch);
    let answers = answers.expect("a crash is not a setup failure");
    assert_eq!(answers.len(), cases.len());
    for (i, answer) in answers.iter().enumerate() {
        match answer {
            Answer::Unknown(why) => {
                assert!(
                    i == 2 && why.starts_with("llvm-mc gave no answer"),
                    "case {i}: {why}"
                )
            }
            // The fake decodes nothing.
            Answer::Invalid => assert_ne!(i, 2),
            other => panic!("case {i}: {other}"),
        }
    }
}
