//! Instruction templates and the one decode that checks them.

use fission_sleigh::runtime::{Base, ConstructorTracer, RuntimeSleighFrontend};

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
