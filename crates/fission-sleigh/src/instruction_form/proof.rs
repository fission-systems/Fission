//! Proving a template: a word it makes is decoded by the processor's path and
//! has to read back as the operands it came from, through the same
//! constructors as every word of its kind.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;

use crate::runtime::{
    reads_as, ConstructorKey, ConstructorTracer, EncodeError, Encoder, Operand,
    RuntimeSleighFrontend, Witness,
};

use super::generate::sample_indices;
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
/// some registers and numbers, and a number of 0 or -1 may encode another way.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    /// A register that binds other constructors than most do.
    Register(String),
    /// A number that does.
    Number(i64),
    Zero,
    MinusOne,
    Other,
}

/// The number of an immediate, or of an address as its form's `domain`
/// measures it.
fn number(operand: &Operand, domain: &Domain, address: u64) -> Option<i64> {
    match operand {
        Operand::Register(_) => None,
        Operand::Immediate(value) => Some(*value),
        Operand::Address(target) => {
            let base = match domain {
                Domain::Address { base, .. } => base.of(address),
                _ => address,
            };
            Some(target.wrapping_sub(base) as i64)
        }
    }
}

/// What every word of each kind bound so far.
#[derive(Debug, Clone)]
pub struct Regions {
    /// Registers that make kinds of their own, at any operand.
    registers: BTreeSet<String>,
    /// Numbers that do, by operand.
    numbers: BTreeSet<(usize, i64)>,
    bound: BTreeMap<Vec<Class>, Vec<(ConstructorKey, usize)>>,
}

impl Regions {
    fn kind(&self, form: &Form, operands: &[Operand], address: u64) -> Vec<Class> {
        operands
            .iter()
            .zip(form.domains)
            .enumerate()
            .map(|(position, (operand, domain))| match operand {
                Operand::Register(name) if self.registers.contains(name) => {
                    Class::Register(name.clone())
                }
                _ => match number(operand, domain, address) {
                    None => Class::Other,
                    Some(value) if self.numbers.contains(&(position, value)) => {
                        Class::Number(value)
                    }
                    Some(0) => Class::Zero,
                    Some(-1) => Class::MinusOne,
                    Some(_) => Class::Other,
                },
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

    /// No kinds yet, with the registers and numbers that make kinds of their
    /// own: those that bind other constructors than most values of their
    /// operand do. Each operand is varied alone, over the values the generator
    /// samples.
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
        let mut regions = Regions {
            registers: BTreeSet::new(),
            numbers: BTreeSet::new(),
            bound: BTreeMap::new(),
        };
        for (position, domain) in form.domains.iter().enumerate() {
            let mut operands = base.clone();
            // The values under each constructor binding.
            let mut groups: Vec<(Vec<(ConstructorKey, usize)>, Vec<Operand>)> = Vec::new();
            for index in sample_indices(domain) {
                operands[position] = domain.operand(index, address);
                let (_, witness) = self.decode(form, template, &operands, address)?;
                let value = operands[position].clone();
                match groups
                    .iter_mut()
                    .find(|(constructors, _)| *constructors == witness.constructors)
                {
                    Some((_, values)) => values.push(value),
                    None => groups.push((witness.constructors, vec![value])),
                }
            }
            let most = groups.iter().map(|(_, values)| values.len()).max();
            let common = groups
                .iter()
                .position(|(_, values)| Some(values.len()) == most);
            for (index, (_, values)) in groups.into_iter().enumerate() {
                if Some(index) == common {
                    continue;
                }
                for value in values {
                    match number(&value, domain, address) {
                        Some(number) => {
                            regions.numbers.insert((position, number));
                        }
                        None => {
                            if let Operand::Register(name) = value {
                                regions.registers.insert(name);
                            }
                        }
                    }
                }
            }
        }
        Ok(regions)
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
