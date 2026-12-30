//! Proving a template: a word it makes is decoded by the processor's path and
//! has to read back as the operands it came from, through the same
//! constructors as every word of its kind.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;

use crate::runtime::{
    reads_as, ConstructorKey, ConstructorTracer, EncodeError, Encoder, Operand,
    RuntimeSleighFrontend, Witness,
};

use super::{Domain, Form, InstructionTemplate, TemplateError};

/// Zeros after a word, for the decoder to look into.
const WINDOW: usize = 16;

/// Why a word does not prove its template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// The template makes no word for the operands.
    Template(TemplateError),
    /// The word does not decode.
    Decode(String),
    /// The instruction is not 4 bytes long.
    Length(usize),
    /// Decoding depended on bytes after the word.
    ReadPastWord(usize),
    /// The word reads as neither the request nor a declared alias.
    Text {
        mnemonic: String,
        operands_text: String,
    },
    /// The decoder bound other constructors than for the other words of its
    /// kind, or reads an address the form does not declare.
    Tree,
    /// The search encoder writes other bytes for these operands, or none.
    Representative(Result<Vec<u8>, EncodeError>),
}

impl std::fmt::Display for Why {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Template(error) => error.fmt(f),
            Self::Decode(error) => write!(f, "the word does not decode: {error}"),
            Self::Length(length) => write!(f, "the word decodes as {length} bytes"),
            Self::ReadPastWord(end) => write!(f, "the decoder read {end} bytes"),
            Self::Text {
                mnemonic,
                operands_text,
            } => write!(f, "the word reads as `{mnemonic} {operands_text}`"),
            Self::Tree => f.write_str(
                "the word binds other constructors or addresses than its form and kind do",
            ),
            Self::Representative(Ok(bytes)) => {
                write!(f, "the search encoder writes {bytes:02x?}")
            }
            Self::Representative(Err(error)) => {
                write!(f, "the search encoder refuses it: {error}")
            }
        }
    }
}

/// The first word that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofFailure {
    /// [`Form::name`].
    pub form: &'static str,
    pub operands: Vec<Operand>,
    pub address: u64,
    pub why: Why,
}

impl std::fmt::Display for ProofFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "form `{}` {:?} at {:#x}: {}",
            self.form, self.operands, self.address, self.why
        )
    }
}

impl std::error::Error for ProofFailure {}

/// What an operand says about the kind of a word: the decoder may choose by
/// some registers, and by a number being 0 or -1.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// A register that binds other constructors than most do.
    Register(String),
    Zero,
    MinusOne,
    Other,
}

/// What every word of each kind bound so far.
#[derive(Debug, Clone)]
pub struct Regions {
    special: BTreeSet<String>,
    bound: BTreeMap<Vec<Class>, Vec<(ConstructorKey, usize)>>,
}

impl Regions {
    fn kind(&self, form: &Form, operands: &[Operand], address: u64) -> Vec<Class> {
        let number = |value: i64| match value {
            0 => Class::Zero,
            -1 => Class::MinusOne,
            _ => Class::Other,
        };
        operands
            .iter()
            .zip(form.domains)
            .map(|(operand, domain)| match operand {
                Operand::Register(name) if self.special.contains(name) => {
                    Class::Register(name.clone())
                }
                Operand::Register(_) => Class::Other,
                Operand::Immediate(value) => number(*value),
                Operand::Address(target) => {
                    let base = match domain {
                        Domain::Address { base, .. } => base.of(address),
                        _ => address,
                    };
                    number(target.wrapping_sub(base) as i64)
                }
            })
            .collect()
    }
}

/// Checks templates of one language.
pub struct Prover {
    tracer: ConstructorTracer,
    encoder: Encoder,
}

impl Prover {
    pub fn new(frontend: &RuntimeSleighFrontend) -> Result<Self> {
        Ok(Self {
            tracer: ConstructorTracer::new(frontend)?,
            encoder: Encoder::new(frontend)?,
        })
    }

    /// No kinds yet, with the registers that make kinds of their own: those
    /// that bind other constructors than most do at some operand.
    pub fn regions(
        &self,
        form: &Form,
        template: &InstructionTemplate,
        address: u64,
    ) -> Result<Regions, ProofFailure> {
        let base: Vec<Operand> = form
            .domains
            .iter()
            .map(|domain| domain.operand(domain.count() / 3, address))
            .collect();
        let mut special = BTreeSet::new();
        for (position, domain) in form.domains.iter().enumerate() {
            let Domain::Registers(names) = domain else {
                continue;
            };
            let mut operands = base.clone();
            let mut bound = Vec::with_capacity(names.len());
            for &name in names.iter() {
                operands[position] = Operand::Register(name.to_string());
                let (_, witness) = self.decode(form, template, &operands, address)?;
                bound.push((name, witness.constructors));
            }
            let common = bound
                .iter()
                .map(|(_, constructors)| constructors)
                .max_by_key(|constructors| {
                    bound
                        .iter()
                        .filter(|(_, other)| other == *constructors)
                        .count()
                });
            special.extend(
                bound
                    .iter()
                    .filter(|(_, constructors)| Some(constructors) != common)
                    .map(|(name, _)| name.to_string()),
            );
        }
        Ok(Regions {
            special,
            bound: BTreeMap::new(),
        })
    }

    /// The word of `operands`, decoded and read back. `regions` must be of the
    /// same form and template, except to compare them.
    pub fn check_word(
        &self,
        form: &Form,
        template: &InstructionTemplate,
        operands: &[Operand],
        address: u64,
        regions: &mut Regions,
    ) -> Result<(), ProofFailure> {
        let (word, witness) = self.decode(form, template, operands, address)?;
        let fail = |why| Err(failure(form, operands, address, why));
        if witness.length != 4 {
            return fail(Why::Length(witness.length));
        }
        if witness.read_end > 4 {
            return fail(Why::ReadPastWord(witness.read_end));
        }
        let request = form.request(operands);
        if reads_as(&request, &witness.mnemonic, &witness.operands_text).is_none() {
            return fail(Why::Text {
                mnemonic: witness.mnemonic,
                operands_text: witness.operands_text,
            });
        }
        if witness.address_bases != form.address_bases() {
            return fail(Why::Tree);
        }
        let kind = regions.kind(form, operands, address);
        match regions.bound.get(&kind) {
            Some(constructors) if *constructors == witness.constructors => Ok(()),
            Some(_) => fail(Why::Tree),
            // The first word of its kind is also the search encoder's.
            None => match self.encoder.encode(&request, address) {
                Ok(found)
                    if found.bytes == word.to_le_bytes()
                        && found.unspecified.iter().all(|&bits| bits == 0) =>
                {
                    regions.bound.insert(kind, witness.constructors);
                    Ok(())
                }
                found => fail(Why::Representative(found.map(|found| found.bytes))),
            },
        }
    }

    /// Checks the tuples at `shard`, `shard + shards`, and so on, and returns
    /// how many there were. `shards` shards check every tuple once.
    pub fn check_shard(
        &self,
        form: &Form,
        template: &InstructionTemplate,
        address: u64,
        shard: u64,
        shards: u64,
    ) -> Result<u64, ProofFailure> {
        let mut regions = self.regions(form, template, address)?;
        let mut checked = 0;
        for index in (shard..form.count()).step_by(shards as usize) {
            let operands = form.operands(index, address);
            self.check_word(form, template, &operands, address, &mut regions)?;
            checked += 1;
        }
        Ok(checked)
    }

    /// The word `template` makes for `operands`, and its decode.
    fn decode(
        &self,
        form: &Form,
        template: &InstructionTemplate,
        operands: &[Operand],
        address: u64,
    ) -> Result<(u32, Witness), ProofFailure> {
        let fail = |why| failure(form, operands, address, why);
        let word = template
            .encode(operands, address)
            .map_err(|error| fail(Why::Template(error)))?;
        let mut bytes = [0; 4 + WINDOW];
        bytes[..4].copy_from_slice(&word.to_le_bytes());
        let witness = self
            .tracer
            .witness(&bytes, address)
            .map_err(|error| fail(Why::Decode(format!("{error:#}"))))?;
        Ok((word, witness))
    }
}

fn failure(form: &Form, operands: &[Operand], address: u64, why: Why) -> ProofFailure {
    ProofFailure {
        form: form.name,
        operands: operands.to_vec(),
        address,
        why,
    }
}
