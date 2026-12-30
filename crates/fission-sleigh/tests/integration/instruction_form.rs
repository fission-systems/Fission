//! Instruction templates and the one decode that checks them.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::path::Path;

use fission_sleigh::instruction_form::{
    BitRun, Domain, Field, Form, GenerateCause, Generator, InstructionTemplate, Prover, Range,
    TemplateError, Why, ADDRESSES,
};
use fission_sleigh::runtime::{
    Alias, Base, ConstructorTracer, Encoder, Operand, Required, RuntimeSleighFrontend,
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

// ---- The proof of a template ------------------------------------------------

const RV_ADD: Form = form(
    "Add",
    "add",
    "{}, {}, {}",
    &[
        Domain::Registers(R),
        Domain::Registers(R),
        Domain::Registers(R),
    ],
);
const RV_SUB: Form = Form {
    aliases: &[Alias {
        mnemonic: "neg",
        syntax: "{0}, {2}",
        requires: &[(1, Required::Register("zero"))],
    }],
    ..form("Sub", "sub", "{}, {}, {}", RV_ADD.domains)
};

/// The template of `form` and what proves it.
fn proven(language: &str, form: &Form) -> (Prover, InstructionTemplate) {
    let frontend = frontend(language);
    let template = Generator::new(&frontend).unwrap().derive(form).unwrap();
    (Prover::new(&frontend).unwrap(), template)
}

fn names(template: &mut InstructionTemplate, field: usize) -> &mut Vec<(&'static str, u32)> {
    match &mut template.fields.to_mut()[field] {
        Field::Register { names, .. } => names.to_mut(),
        other => panic!("{other:?}"),
    }
}

/// Why the word of `operands` is not proven.
fn refusal(
    prover: &Prover,
    form: &Form,
    template: &InstructionTemplate,
    operands: &[Operand],
) -> Why {
    let mut regions = prover.regions(form, template, ADDRESS).unwrap();
    let failure = prover
        .check_word(form, template, operands, ADDRESS, &mut regions)
        .expect_err(form.name);
    assert!(failure.to_string().contains(form.name), "{failure}");
    failure.why
}

fn registers(names: &[&str]) -> Vec<Operand> {
    names
        .iter()
        .map(|name| Operand::Register((*name).to_string()))
        .collect()
}

#[test]
fn shards_cover_every_value_once() {
    const SLLI: Form = form(
        "Slli",
        "slli",
        "{}, {}, {}",
        &[
            Domain::Registers(&["a0", "zero"]),
            Domain::Registers(&["a0", "zero"]),
            Domain::Integers(&[Range {
                min: 0,
                max: 63,
                stride: 1,
            }]),
        ],
    );
    let (prover, template) = proven(RV64, &SLLI);
    let checked: u64 = (0..3)
        .map(|shard| {
            prover
                .check_shard(&SLLI, &template, ADDRESS, shard, 3)
                .unwrap_or_else(|e| panic!("{e}"))
        })
        .sum();
    assert_eq!(checked, SLLI.count());
}

#[test]
fn a_flipped_template_bit_fails() {
    let (prover, mut template) = proven(RV64, &RV_ADD);
    // `add` becomes `sub`.
    template.word ^= 1 << 30;
    let why = refusal(&prover, &RV_ADD, &template, &registers(&["a0", "a1", "a2"]));
    assert!(matches!(why, Why::Text { .. }), "{why:?}");
}

#[test]
fn swapped_register_numbers_fail() {
    let (prover, mut template) = proven(RV64, &RV_ADD);
    for (name, number) in names(&mut template, 0) {
        match *name {
            "a0" => *number = 11,
            "a1" => *number = 10,
            _ => {}
        }
    }
    let why = refusal(&prover, &RV_ADD, &template, &registers(&["a0", "a2", "a3"]));
    assert!(matches!(why, Why::Text { .. }), "{why:?}");
}

#[test]
fn an_undeclared_alias_fails() {
    let (prover, template) = proven(RV64, &RV_SUB);
    let only_from_t0 = Form {
        aliases: &[Alias {
            mnemonic: "neg",
            syntax: "{0}, {2}",
            requires: &[(1, Required::Register("t0"))],
        }],
        ..RV_SUB
    };
    let why = refusal(
        &prover,
        &only_from_t0,
        &template,
        &registers(&["a0", "zero", "a1"]),
    );
    assert!(matches!(why, Why::Text { .. }), "{why:?}");
}

#[test]
fn a_value_that_reads_as_another_instruction_fails_the_proof() {
    // `X` without its last name, the zero register.
    const NOT_ZERO: Domain = Domain::Registers(X.split_at(31).0);
    const CMP: Form = form("Cmp", "cmp", "{}, {}", &[NOT_ZERO, Domain::Registers(X)]);
    let (prover, mut template) = proven(A64, &CMP);
    names(&mut template, 0).push(("xzr", 31));
    const WITH_ZERO: &[Domain] = &[Domain::Registers(X), Domain::Registers(X)];
    let with_zero = Form {
        domains: WITH_ZERO,
        ..CMP
    };
    // `subs xzr, xzr, x1` is `negs`.
    let why = refusal(&prover, &with_zero, &template, &registers(&["xzr", "x1"]));
    assert!(matches!(why, Why::Text { .. }), "{why:?}");
}

#[test]
fn a_duplicate_encoding_fails() {
    const HALFWORDS: Range = Range {
        min: 1 << 16,
        max: 0xFFFF << 16,
        stride: 1 << 16,
    };
    const WITH_ZERO: Range = Range {
        min: 0,
        ..HALFWORDS
    };
    const MOV: Form = form(
        "MovHw1",
        "mov",
        "{}, #{}",
        &[Domain::Registers(X), Domain::Integers(&[HALFWORDS])],
    );
    let (prover, mut template) = proven(A64, &MOV);
    match &mut template.fields.to_mut()[1] {
        Field::Integer { domain, .. } => *domain = Cow::Borrowed(&[WITH_ZERO]),
        other => panic!("{other:?}"),
    }
    const DOMAINS: &[Domain] = &[Domain::Registers(X), Domain::Integers(&[WITH_ZERO])];
    let with_zero = Form {
        domains: DOMAINS,
        ..MOV
    };
    // Zero is written with no shift, not with `lsl #16`.
    let operands = [Operand::Register("x1".into()), Operand::Immediate(0)];
    let why = refusal(&prover, &with_zero, &template, &operands);
    assert!(matches!(why, Why::Representative(Ok(_))), "{why:?}");
}

#[test]
fn other_constructors_in_a_region_fail() {
    let (prover, add) = proven(RV64, &RV_ADD);
    let (_, sub) = proven(RV64, &RV_SUB);
    let operands = registers(&["a0", "a1", "a2"]);
    let mut regions = prover.regions(&RV_ADD, &add, ADDRESS).unwrap();
    prover
        .check_word(&RV_ADD, &add, &operands, ADDRESS, &mut regions)
        .unwrap_or_else(|e| panic!("{e}"));
    let failure = prover
        .check_word(&RV_SUB, &sub, &operands, ADDRESS, &mut regions)
        .expect_err("the same operands, other constructors");
    assert!(matches!(failure.why, Why::Tree), "{failure}");
}

/// SLEIGH has an `sbfx` constructor of its own for a width of 1.
#[test]
fn a_number_that_selects_other_constructors_is_its_own_kind() {
    const SBFX: Form = form(
        "Sbfx",
        "sbfx",
        "{}, {}, #{}, #{}",
        &[
            Domain::Registers(X),
            Domain::Registers(X),
            Domain::Integers(&[Range {
                min: 0,
                max: 0,
                stride: 1,
            }]),
            Domain::Integers(&[Range {
                min: 1,
                max: 7,
                stride: 1,
            }]),
        ],
    );
    let (prover, template) = proven(A64, &SBFX);
    let checked = prover
        .check_shard(&SBFX, &template, ADDRESS, 0, 1)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(checked, SBFX.count());
}

/// Discovery samples large domains, so it can miss a value that selects other
/// constructors. Being the first of its kind to be checked must not make that
/// value what the kind is held to: another shard would hold the kind to
/// another.
#[test]
fn a_value_discovery_missed_fails_even_when_checked_first() {
    const fn sbfx(widths: &'static [Domain]) -> Form {
        form("Sbfx", "sbfx", "{}, {}, #{}, #{}", widths)
    }
    const ZERO_LSB: Domain = Domain::Integers(&[Range {
        min: 0,
        max: 0,
        stride: 1,
    }]);
    const SEEN: Form = sbfx(&[
        Domain::Registers(X),
        Domain::Registers(X),
        ZERO_LSB,
        Domain::Integers(&[Range {
            min: 2,
            max: 7,
            stride: 1,
        }]),
    ]);
    const ALL: Form = sbfx(&[
        Domain::Registers(X),
        Domain::Registers(X),
        ZERO_LSB,
        Domain::Integers(&[Range {
            min: 1,
            max: 7,
            stride: 1,
        }]),
    ]);
    let (prover, template) = proven(A64, &ALL);
    // Regions that never saw a width of 1.
    let mut regions = prover.regions(&SEEN, &template, ADDRESS).unwrap();
    let operands = vec![
        Operand::Register("x0".into()),
        Operand::Register("x0".into()),
        Operand::Immediate(0),
        Operand::Immediate(1),
    ];
    let failure = prover
        .check_word(&ALL, &template, &operands, ADDRESS, &mut regions)
        .expect_err("a width of 1 binds another constructor");
    assert!(matches!(failure.why, Why::Tree), "{failure}");
}

/// The proof visits the form's values. A template that takes others makes
/// words that no shard decodes.
#[test]
fn a_template_that_takes_other_values_than_its_form_fails() {
    fn refused(language: &str, whole: &Form, narrowed: &[Domain], operand: usize) {
        let (prover, template) = proven(language, whole);
        let narrowed = Form {
            domains: Box::leak(narrowed.to_vec().into_boxed_slice()),
            ..*whole
        };
        let failure = prover
            .check_shard(&narrowed, &template, ADDRESS, 0, narrowed.count())
            .expect_err(narrowed.name);
        assert_eq!(failure.why, Why::Domain { operand }, "{failure}");
    }
    const FEWER: &[Range] = &[Range {
        min: 0,
        max: 4088,
        stride: 8,
    }];
    let [rd, rs1, rs2] = [Domain::Registers(R); 3];
    refused(
        RV64,
        &RV_ADD,
        &[Domain::Registers(R.split_at(31).0), rs1, rs2],
        0,
    );
    refused(RV64, &RV_ADD, &[rd, rs1, Domain::Registers(&R[1..])], 2);
    refused(
        A64,
        &LDR,
        &[LDR.domains[0], LDR.domains[1], Domain::Integers(FEWER)],
        2,
    );
    refused(
        A64,
        &B,
        &[Domain::Address {
            base: Base::Instruction,
            displacements: FEWER,
        }],
        0,
    );
}

/// The last two registers of the slowest operand, swapped: every shard holds
/// words with them, far from its first.
#[test]
fn every_shard_reports_a_wrong_word() {
    let (prover, mut template) = proven(RV64, &RV_ADD);
    for (name, number) in names(&mut template, 0) {
        match *name {
            "t5" => *number = 31,
            "t6" => *number = 30,
            _ => {}
        }
    }
    for shard in 0..3 {
        let failure = prover
            .check_shard(&RV_ADD, &template, ADDRESS, shard, 3)
            .expect_err("a shard with a wrong word");
        assert!(matches!(failure.why, Why::Text { .. }), "{failure}");
    }
}

#[test]
fn a_form_names_every_tuple_once() {
    let tuples: BTreeSet<String> = (0..RV_ADD.count())
        .map(|index| format!("{:?}", RV_ADD.operands(index, ADDRESS)))
        .collect();
    assert_eq!(tuples.len() as u64, RV_ADD.count());
}

/// At a page's first instruction a page base and an instruction base give the
/// same text and bytes, so only the base itself tells them apart.
#[test]
fn a_wrong_address_base_fails_the_proof() {
    let (prover, mut template) = proven(A64, &ADRP);
    match &mut template.fields.to_mut()[1] {
        Field::Address { base, .. } => *base = Base::Instruction,
        other => panic!("{other:?}"),
    }
    let operands = [Operand::Register("x10".into()), Operand::Address(ADDRESS)];
    let why = refusal(&prover, &ADRP_AS_INSTRUCTION_RELATIVE, &template, &operands);
    assert_eq!(why, Why::AddressBase);
}

/// `ldar` has bits that should be one and that the decoder ignores. The search
/// encoder says it did not decide them; a word equal to its bytes proves
/// nothing about them.
#[test]
fn an_undecided_bit_fails_the_proof() {
    let operands = registers(&["x0", "x0"]);
    let found = Encoder::new(&frontend(A64))
        .unwrap()
        .encode(&LDAR.request(&operands), ADDRESS)
        .unwrap();
    assert!(found.unspecified.iter().any(|&bits| bits != 0));
    let numbered = |names: &[&'static str], to| Field::Register {
        names: names.iter().copied().zip(0..).collect(),
        runs: Cow::Owned(vec![BitRun {
            from: 0,
            to,
            len: 5,
        }]),
    };
    let template = InstructionTemplate {
        word: u32::from_le_bytes(found.bytes.as_slice().try_into().unwrap()),
        fields: Cow::Owned(vec![numbered(X, 0), numbered(XSP, 5)]),
    };
    let prover = Prover::new(&frontend(A64)).unwrap();
    let why = refusal(&prover, &LDAR, &template, &operands);
    assert!(matches!(why, Why::Representative(Ok(_))), "{why:?}");
}

/// A compressed instruction is not a word of 4 bytes.
#[test]
fn a_shorter_instruction_fails_the_proof() {
    const C_MV: Form = form("CMv", "mv", "a0, a1", &[]);
    let template = InstructionTemplate {
        word: 0x852e,
        fields: Cow::Borrowed(&[]),
    };
    let prover = Prover::new(&frontend(RV64)).unwrap();
    assert_eq!(refusal(&prover, &C_MV, &template, &[]), Why::Length(2));
}

#[test]
fn operands_the_template_refuses_fail_the_proof() {
    let (prover, template) = proven(RV64, &RV_ADD);
    let why = refusal(&prover, &RV_ADD, &template, &registers(&["a0", "a1", "q9"]));
    assert_eq!(why, Why::Template(TemplateError::Operand { index: 2 }));
}

/// The constructors a word binds include those of its operands' tables.
#[test]
fn a_witness_tells_operand_constructors_apart() {
    let frontend = frontend(A64);
    let tracer = ConstructorTracer::new(&frontend).unwrap();
    let bound = |word| tracer.witness(&window(word), ADDRESS).unwrap().constructors;
    // `add x0, x1, x2` and `add x0, xzr, x2`.
    assert_ne!(bound(0x8b02_0020), bound(0x8b02_03e0));
}

/// The edges of each address form's reach, written across the address space.
#[test]
fn address_forms_read_back_at_every_address() {
    for (language, form, displacements) in [(A64, &B, 5), (RV64, &JAL, 5), (A64, &ADRP, 1)] {
        let (prover, template) = proven(language, form);
        let checked = prover
            .check_addresses(form, &template)
            .unwrap_or_else(|e| panic!("{e}"));
        // At the middle of the address space a word may not decode.
        let addresses = ADDRESSES.len() as u64;
        assert!(
            (displacements * (addresses - 1)..=displacements * addresses).contains(&checked),
            "{}: {checked}",
            form.name
        );
    }
    let (prover, template) = proven(A64, &ADD);
    assert_eq!(prover.check_addresses(&ADD, &template), Ok(0));
}

#[test]
fn a_wrong_address_base_fails_at_the_first_address() {
    let (prover, mut template) = proven(A64, &ADRP);
    match &mut template.fields.to_mut()[1] {
        Field::Address { base, .. } => *base = Base::Instruction,
        other => panic!("{other:?}"),
    }
    let failure = prover
        .check_addresses(&ADRP_AS_INSTRUCTION_RELATIVE, &template)
        .expect_err("`adrp` reads its own page");
    assert_eq!((failure.address, failure.why), (0, Why::AddressBase));
}
