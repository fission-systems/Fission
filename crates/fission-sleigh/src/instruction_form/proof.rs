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
use super::{Domain, Field, Form, InstructionTemplate, Range, TemplateError};

/// Zeros after a word, for the decoder to look into.
const WINDOW: usize = 16;

/// Where [`Prover::check_addresses`] writes each address form: both ends of the
/// address space, a page boundary, the 2^32 boundary and the signed middle.
pub const ADDRESSES: [u64; 8] = [
    0,
    4,
    0xffc,
    0x1000,
    1 << 31,
    1 << 32,
    MIDDLE,
    u64::MAX - 0xfff,
];

/// The last page below the signed middle. A word may not decode there; one that
/// does is checked like any other.
const MIDDLE: u64 = (1 << 63) - 0x1000;

/// Where the constructors that [`Prover::check_addresses`] holds words to are
/// read.
const REFERENCE: u64 = 0x1000_0000;

/// Why a word does not prove its template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// The template makes no word for the operands.
    Template(TemplateError),
    /// The template takes other values for this operand than the form
    /// enumerates, so the proof would not visit every word it makes.
    Domain { operand: usize },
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
    /// kind.
    Tree,
    /// The word's addresses are not measured from the bases the form
    /// declares.
    AddressBase,
    /// The search encoder writes other bytes for these operands, or none.
    Representative(Result<Vec<u8>, EncodeError>),
}

impl std::fmt::Display for Why {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Template(error) => error.fmt(f),
            Self::Domain { operand } => write!(
                f,
                "operand {operand} of the template takes other values than the form's"
            ),
            Self::Decode(error) => write!(f, "the word does not decode: {error}"),
            Self::Length(length) => write!(f, "the word decodes as {length} bytes"),
            Self::ReadPastWord(end) => write!(f, "the decoder read {end} bytes"),
            Self::Text {
                mnemonic,
                operands_text,
            } => write!(f, "the word reads as `{mnemonic} {operands_text}`"),
            Self::Tree => f.write_str("the word binds other constructors than its kind does"),
            Self::AddressBase => {
                f.write_str("the word measures an address from another base than its form does")
            }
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
    /// By operand, a value of [`Class::Other`] with the common constructors,
    /// when the operand has one.
    common: Vec<Option<Operand>>,
    bound: BTreeMap<Vec<Class>, Vec<(ConstructorKey, usize)>>,
}

impl Regions {
    fn class(&self, position: usize, operand: &Operand, domain: &Domain, address: u64) -> Class {
        match operand {
            Operand::Register(name) if self.registers.contains(name) => {
                Class::Register(name.clone())
            }
            _ => match number(operand, domain, address) {
                None => Class::Other,
                Some(value) if self.numbers.contains(&(position, value)) => Class::Number(value),
                Some(0) => Class::Zero,
                Some(-1) => Class::MinusOne,
                Some(_) => Class::Other,
            },
        }
    }

    fn kind(&self, form: &Form, operands: &[Operand], address: u64) -> Vec<Class> {
        operands
            .iter()
            .zip(form.domains)
            .enumerate()
            .map(|(position, (operand, domain))| self.class(position, operand, domain, address))
            .collect()
    }

    /// The tuple that stands for `kind`, the kind of `operands`: the same for
    /// every word of the kind, so that shards hold a kind to the same word.
    fn representative(&self, operands: &[Operand], kind: &[Class]) -> Vec<Operand> {
        operands
            .iter()
            .zip(kind)
            .zip(&self.common)
            .map(|((operand, class), common)| match (class, common) {
                (Class::Other, Some(common)) => common.clone(),
                _ => operand.clone(),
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
            common: Vec::new(),
            bound: BTreeMap::new(),
        };
        // By operand, the values under the most common binding.
        let mut usual = Vec::with_capacity(form.domains.len());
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
                    usual.push(values);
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
        let common = usual
            .into_iter()
            .zip(form.domains)
            .enumerate()
            .map(|(position, (values, domain))| {
                values
                    .into_iter()
                    .find(|value| regions.class(position, value, domain, address) == Class::Other)
            })
            .collect();
        regions.common = common;
        Ok(regions)
    }

    /// The word of `operands`, decoded and read back. `regions` must be of the
    /// same form, template and address, except to compare them.
    pub fn check_word(
        &self,
        form: &Form,
        template: &InstructionTemplate,
        operands: &[Operand],
        address: u64,
        regions: &mut Regions,
    ) -> Result<(), ProofFailure> {
        let (_, witness) = self.decode(form, template, operands, address)?;
        let fail = |why| Err(failure(form, operands, address, why));
        read_back(form, operands, address, &witness)?;
        let kind = regions.kind(form, operands, address);
        match regions.bound.get(&kind) {
            Some(constructors) if *constructors == witness.constructors => Ok(()),
            Some(_) => fail(Why::Tree),
            // The word that stands for the kind is also the search encoder's.
            None => {
                let representative = regions.representative(operands, &kind);
                let (word, stands) = self.decode(form, template, &representative, address)?;
                self.search_writes(form, &representative, address, word)?;
                let same = stands.constructors == witness.constructors;
                regions.bound.insert(kind, stands.constructors);
                if same {
                    Ok(())
                } else {
                    fail(Why::Tree)
                }
            }
        }
    }

    /// Writes an address form at every address of [`ADDRESSES`] and checks each
    /// word as [`Prover::check_word`] does, except that every word is compared
    /// with the search encoder's and held to the constructors it binds at one
    /// ordinary address. Returns how many words were checked; a form with no
    /// address operand has none.
    pub fn check_addresses(
        &self,
        form: &Form,
        template: &InstructionTemplate,
    ) -> Result<u64, ProofFailure> {
        let mut checked = 0;
        for (position, domain) in form.domains.iter().enumerate() {
            let Domain::Address {
                base,
                displacements,
            } = domain
            else {
                continue;
            };
            for displacement in edges(displacements) {
                let at = |address: u64| {
                    let mut operands: Vec<Operand> = form
                        .domains
                        .iter()
                        .map(|domain| domain.operand(domain.count() / 3, address))
                        .collect();
                    operands[position] =
                        Operand::Address(base.of(address).wrapping_add(displacement as u64));
                    operands
                };
                let (_, reference) = self.decode(form, template, &at(REFERENCE), REFERENCE)?;
                for address in ADDRESSES {
                    let operands = at(address);
                    let (word, witness) = match self.decode(form, template, &operands, address) {
                        Err(failure)
                            if address == MIDDLE && matches!(failure.why, Why::Decode(_)) =>
                        {
                            continue
                        }
                        decoded => decoded?,
                    };
                    read_back(form, &operands, address, &witness)?;
                    if witness.constructors != reference.constructors {
                        return Err(failure(form, &operands, address, Why::Tree));
                    }
                    self.search_writes(form, &operands, address, word)?;
                    checked += 1;
                }
            }
        }
        Ok(checked)
    }

    /// The search encoder writes `word` for `operands`, and decides every bit.
    fn search_writes(
        &self,
        form: &Form,
        operands: &[Operand],
        address: u64,
        word: u32,
    ) -> Result<(), ProofFailure> {
        match self.encoder.encode(&form.request(operands), address) {
            Ok(found)
                if found.bytes == word.to_le_bytes()
                    && found.unspecified.iter().all(|&bits| bits == 0) =>
            {
                Ok(())
            }
            found => Err(failure(
                form,
                operands,
                address,
                Why::Representative(found.map(|found| found.bytes)),
            )),
        }
    }

    /// Checks the tuples at `shard`, `shard + shards`, and so on, and returns
    /// how many there were. `shards` shards check every tuple once, which is
    /// every word of the template: one that takes other values than the form
    /// enumerates is refused.
    pub fn check_shard(
        &self,
        form: &Form,
        template: &InstructionTemplate,
        address: u64,
        shard: u64,
        shards: u64,
    ) -> Result<u64, ProofFailure> {
        let failed = |why| failure(form, &[], address, why);
        if template.fields.len() != form.domains.len() {
            return Err(failed(Why::Template(TemplateError::OperandCount {
                expected: template.fields.len(),
                got: form.domains.len(),
            })));
        }
        let mut pairs = template.fields.iter().zip(form.domains);
        if let Some(operand) = pairs.position(|(field, domain)| !takes(field, domain)) {
            return Err(failed(Why::Domain { operand }));
        }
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

/// The decode says the word is one instruction of 4 bytes that reads nothing
/// after them, is written as asked and measures its addresses as declared.
fn read_back(
    form: &Form,
    operands: &[Operand],
    address: u64,
    witness: &Witness,
) -> Result<(), ProofFailure> {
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
            mnemonic: witness.mnemonic.clone(),
            operands_text: witness.operands_text.clone(),
        });
    }
    if witness.address_bases != form.address_bases() {
        return fail(Why::AddressBase);
    }
    Ok(())
}

/// Each range's ends, and 0 and one stride either side where the ranges hold
/// them.
fn edges(ranges: &[Range]) -> BTreeSet<i64> {
    let mut edges = BTreeSet::new();
    for range in ranges {
        let stride = range.stride as i64;
        edges.extend([range.min, range.max]);
        edges.extend(
            [0, -stride, stride]
                .into_iter()
                .filter(|&value| ranges.iter().any(|range| range.contains(value))),
        );
    }
    edges
}

fn failure(form: &Form, operands: &[Operand], address: u64, why: Why) -> ProofFailure {
    ProofFailure {
        form: form.name,
        operands: operands.to_vec(),
        address,
        why,
    }
}

/// Whether `field` takes exactly the values of `domain`.
fn takes(field: &Field, domain: &Domain) -> bool {
    match (field, domain) {
        (Field::Register { names, .. }, Domain::Registers(enumerated)) => {
            names.iter().map(|(name, _)| name).eq(enumerated.iter())
        }
        (Field::Integer { domain: taken, .. }, Domain::Integers(enumerated)) => {
            taken.as_ref() == *enumerated
        }
        (
            Field::Address {
                base: from,
                domain: taken,
                ..
            },
            Domain::Address {
                base,
                displacements,
            },
        ) => from == base && taken.as_ref() == *displacements,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Another encoding of 0 or -1 must be compared with the search encoder
    /// even when other numbers of the operand were seen first.
    #[test]
    fn zero_and_minus_one_are_kinds_of_their_own() {
        const FORM: Form = Form {
            name: "Numbers",
            mnemonic: "numbers",
            syntax: "{}",
            domains: &[Domain::Integers(&[])],
            aliases: &[],
        };
        let regions = Regions {
            registers: BTreeSet::new(),
            numbers: BTreeSet::new(),
            common: Vec::new(),
            bound: BTreeMap::new(),
        };
        let kind = |number| regions.kind(&FORM, &[Operand::Immediate(number)], 0);
        assert_eq!(kind(5), kind(6));
        assert_ne!(kind(0), kind(5));
        assert_ne!(kind(-1), kind(5));
        assert_ne!(kind(0), kind(-1));
    }
}
