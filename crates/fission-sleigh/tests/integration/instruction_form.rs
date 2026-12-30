//! Instruction templates and the one decode that checks them.

use std::path::Path;

use fission_sleigh::instruction_form::{Domain, Form, GenerateCause, Generator, Range};
use fission_sleigh::runtime::{
    Alias, Base, ConstructorTracer, Encoder, Required, RuntimeSleighFrontend,
};

const A64: &str = "AARCH64:LE:64:v8A";
const RV64: &str = "RISCV:LE:64:default";
const ADDRESS: u64 = 0x1000;

fn frontend(language: &str) -> RuntimeSleighFrontend {
    RuntimeSleighFrontend::new_for_language(language).unwrap()
}

/// `word` followed by enough zeros for a decoder to look into.
fn window(word: u32) -> Vec<u8> {
    let mut bytes = word.to_le_bytes().to_vec();
    bytes.resize(20, 0);
    bytes
}

#[test]
fn a_witness_agrees_with_the_decoder() {
    let cases: [(&str, &[u32]); 2] = [
        (
            A64,
            &[
                0x8b0b_0149,
                0xf940_0149,
                0x1400_0001,
                0x9000_0009,
                0xd280_0009,
            ],
        ),
        (RV64, &[0x0050_0513, 0x0080_006f, 0x0000_8067]),
    ];
    for (language, words) in cases {
        let frontend = frontend(language);
        let tracer = ConstructorTracer::new(&frontend).unwrap();
        for &word in words {
            let bytes = window(word);
            let witness = tracer.witness(&bytes, ADDRESS).unwrap();
            let decoded = frontend
                .decode_instruction_with_context_override(&bytes, ADDRESS, None)
                .unwrap();
            assert_eq!(
                (&witness.mnemonic, &witness.operands_text),
                (&decoded.mnemonic, &decoded.operands_text),
                "{word:08x}"
            );
            assert_eq!((witness.length, witness.read_end), (4, 4), "{word:08x}");
            let (traced, _) = tracer.trace(&bytes, ADDRESS).unwrap();
            assert!(!witness.constructors.is_empty(), "{word:08x}");
            assert!(
                witness.constructors.iter().all(|c| traced.contains(c)),
                "{word:08x}: {:?} outside {traced:?}",
                witness.constructors
            );
            let relative: &[Option<Base>] = match word {
                // `b` and `j` print their target, `adrp` the target's page.
                0x1400_0001 | 0x0080_006f => &[Some(Base::Instruction)],
                0x9000_0009 => &[Some(Base::Page)],
                _ => &[],
            };
            assert_eq!(witness.address_bases, relative, "{word:08x}");
        }
    }
}

// ---- Templates derived from forms -------------------------------------------

const X: &[&str] = &[
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30", "xzr",
];
const XSP: &[&str] = &[
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30", "sp",
];
const R: &[&str] = &[
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
    "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
    "t5", "t6",
];

const ZERO: &[Range] = &[Range {
    min: 0,
    max: 0,
    stride: 1,
}];
const WIDTHS: &[Range] = &[Range {
    min: 1,
    max: 63,
    stride: 1,
}];

/// AArch64 prints an offset of zero as no offset.
const LDR_BARE: Alias<'static> = Alias {
    mnemonic: "ldr",
    syntax: "{0}, [{1}]",
    requires: &[(2, Required::Immediate(0))],
};
const MV: Alias<'static> = Alias {
    mnemonic: "mv",
    syntax: "{0}, {1}",
    requires: &[(2, Required::Immediate(0))],
};
const LI: Alias<'static> = Alias {
    mnemonic: "li",
    syntax: "{0}, {2}",
    requires: &[(1, Required::Register("zero"))],
};

const fn form(
    name: &'static str,
    mnemonic: &'static str,
    syntax: &'static str,
    domains: &'static [Domain],
) -> Form {
    Form {
        name,
        mnemonic,
        syntax,
        domains,
        aliases: &[],
    }
}

const ADD: Form = form(
    "AddShifted",
    "add",
    "{}, {}, {}",
    &[
        Domain::Registers(X),
        Domain::Registers(X),
        Domain::Registers(X),
    ],
);
const LDR: Form = Form {
    aliases: &[LDR_BARE],
    ..form(
        "LdrXImm",
        "ldr",
        "{}, [{}, #{}]",
        &[
            Domain::Registers(X),
            Domain::Registers(XSP),
            Domain::Integers(&[Range {
                min: 0,
                max: 32760,
                stride: 8,
            }]),
        ],
    )
};
const UBFX: Form = form(
    "Ubfx",
    "ubfx",
    "{}, {}, #{}, #{}",
    &[
        Domain::Registers(X),
        Domain::Registers(X),
        Domain::Integers(ZERO),
        Domain::Integers(WIDTHS),
    ],
);
const SBFX_EVERY_WIDTH: Form = form("Sbfx", "sbfx", "{}, {}, #{}, #{}", UBFX.domains);
const B_DISPLACEMENTS: &[Range] = &[Range {
    min: -(1 << 27),
    max: (1 << 27) - 4,
    stride: 4,
}];
const B: Form = form(
    "B",
    "b",
    "{}",
    &[Domain::Address {
        base: Base::Instruction,
        displacements: B_DISPLACEMENTS,
    }],
);
const ADRP: Form = form(
    "Adrp",
    "adrp",
    "{}, {}",
    &[
        Domain::Registers(X),
        Domain::Address {
            base: Base::Page,
            displacements: ZERO,
        },
    ],
);
const ADRP_AS_INSTRUCTION_RELATIVE: Form = form(
    "Adrp",
    "adrp",
    "{}, {}",
    &[
        Domain::Registers(X),
        Domain::Address {
            base: Base::Instruction,
            displacements: ZERO,
        },
    ],
);
const LDAR: Form = form(
    "Ldar",
    "ldar",
    "{}, [{}]",
    &[Domain::Registers(X), Domain::Registers(XSP)],
);
const ADDI: Form = Form {
    aliases: &[
        Alias {
            mnemonic: "nop",
            syntax: "",
            requires: &[
                (0, Required::Register("zero")),
                (1, Required::Register("zero")),
                (2, Required::Immediate(0)),
            ],
        },
        MV,
        LI,
    ],
    ..form(
        "Addi",
        "addi",
        "{}, {}, {}",
        &[
            Domain::Registers(R),
            Domain::Registers(R),
            Domain::Integers(&[Range {
                min: -2048,
                max: 2047,
                stride: 1,
            }]),
        ],
    )
};
const JAL: Form = Form {
    aliases: &[Alias {
        mnemonic: "j",
        syntax: "{1}",
        requires: &[(0, Required::Register("zero"))],
    }],
    ..form(
        "Jal",
        "jal",
        "{}, {}",
        &[
            Domain::Registers(R),
            Domain::Address {
                base: Base::Instruction,
                displacements: &[Range {
                    min: -(1 << 20),
                    max: (1 << 20) - 2,
                    stride: 2,
                }],
            },
        ],
    )
};

/// SplitMix64: any fixed sequence will do.
fn draws(mut state: u64) -> impl FnMut() -> u64 {
    move || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

#[test]
fn derived_templates_match_the_search_encoder() {
    // Not the address templates are derived at, and not on a page boundary.
    const ELSEWHERE: u64 = 0x4000_1ffc;
    let targets: [(&str, &[Form]); 2] = [(A64, &[ADD, LDR, UBFX, B, ADRP]), (RV64, &[ADDI, JAL])];
    for (language, forms) in targets {
        let frontend = frontend(language);
        let generator = Generator::new(&frontend).unwrap();
        let encoder = Encoder::new(&frontend).unwrap();
        let mut draw = draws(7);
        for form in forms {
            let template = generator.derive(form).unwrap_or_else(|e| panic!("{e}"));
            for _ in 0..256 {
                let operands = form.operands(draw() % form.count(), ELSEWHERE);
                let found = encoder
                    .encode(&form.request(&operands), ELSEWHERE)
                    .unwrap_or_else(|e| panic!("{} {operands:?}: {e}", form.name));
                let word = u32::from_le_bytes(found.bytes.try_into().unwrap());
                assert_eq!(
                    template.encode(&operands, ELSEWHERE),
                    Ok(word),
                    "{} {operands:?}",
                    form.name
                );
            }
        }
    }
}

fn cause(language: &str, form: &Form) -> GenerateCause {
    let generator = Generator::new(&frontend(language)).unwrap();
    let error = generator.derive(form).expect_err(form.name);
    assert!(error.to_string().contains(form.name), "{error}");
    error.cause
}

#[test]
fn a_wrong_address_base_fails_generation() {
    let got = cause(A64, &ADRP_AS_INSTRUCTION_RELATIVE);
    assert!(
        matches!(got, GenerateCause::Address { operand: 1 }),
        "{got:?}"
    );
}

/// A width of 8 from bit 0 is `sxtb`.
#[test]
fn a_value_that_reads_as_another_instruction_fails_generation() {
    let got = cause(A64, &SBFX_EVERY_WIDTH);
    assert!(
        matches!(got, GenerateCause::Value { operand: 3, .. }),
        "{got:?}"
    );
}

#[test]
fn an_undecided_bit_fails_generation() {
    let got = cause(A64, &LDAR);
    assert!(matches!(got, GenerateCause::Undecided), "{got:?}");
}

/// A logical immediate is a rotated run of ones, which no template rule writes.
#[test]
fn a_value_no_rule_places_fails_generation() {
    const AND: Form = form(
        "AndImmediate",
        "and",
        "{}, {}, #{}",
        &[
            Domain::Registers(XSP),
            Domain::Registers(X),
            Domain::Integers(&[Range {
                min: 1,
                max: 4,
                stride: 1,
            }]),
        ],
    );
    let got = cause(A64, &AND);
    assert!(
        matches!(got, GenerateCause::Unexplained { operand: 2 }),
        "{got:?}"
    );
}

// ---- Where generation reads its spec ----------------------------------------

/// Set in the child that runs under an overridden spec root.
const CHILD: &str = "FISSION_TEST_OVERRIDDEN_SPEC_ROOT";

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A generated table must come from the spec this binary was built with, and
/// even an exact copy elsewhere is not known to be it.
#[test]
fn an_overridden_spec_root_is_refused() {
    if std::env::var_os(CHILD).is_some() {
        let error = RuntimeSleighFrontend::new_uncached(A64)
            .err()
            .expect("an overridden spec root is refused");
        assert!(error.to_string().contains("overridden"), "{error:#}");
        return;
    }
    let copy = std::env::temp_dir().join(format!("fission-spec-copy-{}", std::process::id()));
    copy_tree(
        &fission_core::resource_roots::embedded_sleigh_specs_root(),
        &copy,
    );
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "instruction_form::an_overridden_spec_root_is_refused",
            "--exact",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("FISSION_SLEIGH_SPEC_DIR", &copy)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&copy).unwrap();
    let said = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && said.contains("1 passed"),
        "{said}{}",
        String::from_utf8_lossy(&child.stderr)
    );
}
