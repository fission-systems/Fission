//! Instruction words from the SLEIGH tables: an instruction is asked for the
//! way SLEIGH prints it, and the encoder returns only bytes it reads back as
//! that request.

use std::sync::OnceLock;

use fission_sleigh::runtime::{Encoder, InstructionRequest, Operand, RuntimeSleighFrontend};

use super::asm::Pending;

/// An instruction's mnemonic and the pseudo-instructions its bytes may be read
/// back as.
#[derive(Debug, Clone, Copy)]
pub(super) struct Insn {
    pub mnemonic: &'static str,
    pub aliases: &'static [&'static str],
}

impl Insn {
    pub const fn new(mnemonic: &'static str) -> Self {
        Self {
            mnemonic,
            aliases: &[],
        }
    }

    pub const fn or_read_as(mut self, aliases: &'static [&'static str]) -> Self {
        self.aliases = aliases;
        self
    }
}

pub(super) struct Sleigh {
    encoder: Encoder,
}

impl Sleigh {
    pub(super) fn new(language: &str) -> Result<Self, String> {
        let encoder = RuntimeSleighFrontend::new_for_language(language)
            .and_then(|frontend| Encoder::new(&frontend))
            .map_err(|error| format!("no encoder for {language}: {error:#}"))?;
        Ok(Self { encoder })
    }

    /// The encoder kept in `cell`, built once per process: it reads every
    /// constructor of the language.
    pub(super) fn shared(
        cell: &'static OnceLock<Result<Self, String>>,
        language: &str,
    ) -> Result<&'static Self, String> {
        cell.get_or_init(|| Self::new(language))
            .as_ref()
            .map_err(Clone::clone)
    }

    /// The word of a branch at `address` whose label is at `target`.
    pub(super) fn branch(
        &self,
        pending: &Pending,
        address: u64,
        target: u64,
    ) -> Result<u32, String> {
        let mut operands = pending.operands.clone();
        operands.push(Operand::Address(target));
        self.word(pending.insn, pending.syntax, &operands, address)
    }

    /// The word for one instruction at `address`.
    pub(super) fn word(
        &self,
        insn: Insn,
        syntax: &str,
        operands: &[Operand],
        address: u64,
    ) -> Result<u32, String> {
        let request = InstructionRequest {
            mnemonic: insn.mnemonic,
            syntax,
            operands,
            accept_aliases: insn.aliases,
        };
        let failed = |why: String| {
            format!(
                "`{} {syntax}` {operands:?} at {address:#x}: {why}",
                insn.mnemonic
            )
        };
        let encoded = self
            .encoder
            .encode(&request, address)
            .map_err(|error| failed(error.to_string()))?;
        if encoded.unspecified.iter().any(|&mask| mask != 0) {
            // Zero may not be what the processor expects there.
            return Err(failed(format!(
                "the tables leave bits {:02x?} undecided",
                encoded.unspecified
            )));
        }
        let length = encoded.bytes.len();
        let bytes = encoded
            .bytes
            .try_into()
            .map_err(|_| failed(format!("{length} bytes, not one word")))?;
        Ok(u32::from_le_bytes(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_that_does_not_fit_is_an_error_naming_the_instruction() {
        let sleigh = Sleigh::new("RISCV:LE:64:default").expect("encoder");
        let register = |name: &str| Operand::Register(name.to_string());
        let addi = |value| {
            sleigh.word(
                Insn::new("addi"),
                "{}, {}, {}",
                &[register("t0"), register("t1"), Operand::Immediate(value)],
                0x40,
            )
        };
        assert_eq!(addi(2047), Ok(0x7ff3_0293));
        let error = addi(2048).expect_err("2048 does not fit 12 signed bits");
        assert!(error.contains("addi") && error.contains("0x40"), "{error}");
    }

    #[test]
    fn a_word_with_bits_nothing_decided_is_refused() {
        let sleigh = Sleigh::new("AARCH64:LE:64:v8A").expect("encoder");
        let register = |name: &str| Operand::Register(name.to_string());
        // The tables leave the should-be-one fields of LDAR's Xt form open.
        let word = sleigh.word(
            Insn::new("ldar"),
            "{}, [{}]",
            &[register("x0"), register("x1")],
            0,
        );
        assert!(word.is_err(), "{word:x?}");
    }
}
