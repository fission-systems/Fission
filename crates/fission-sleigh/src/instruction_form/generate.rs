//! Deriving a form's template from what the search encoder writes for it.
//!
//! The form is written once with a base value for every operand, then again
//! with one operand varied at a time. The bits that change are the operand's,
//! and the rule that says how its value fills them has to explain every one of
//! those words. A template is returned only when it also reproduces the
//! search encoder on tuples that vary every operand together.

use std::borrow::Cow;
use std::collections::BTreeSet;

use crate::runtime::{ConstructorTracer, EncodeError, Encoder, Operand, RuntimeSleighFrontend};

use super::template::gather;
use super::{BitRun, Domain, Field, Form, InstructionTemplate, Range};

/// Where forms are written while their templates are derived.
const ADDRESS: u64 = 0x1000_0000;
/// The largest number or address domain sampled whole.
const EXHAUSTIVE: u64 = 4096;
/// Sampled values of a larger domain, and tuples that vary every operand.
const DRAWS: usize = 256;
/// Zeros after an instruction, for the decoder to look into.
const WINDOW: usize = 16;

/// Why a form has no template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenerateError {
    /// [`Form::name`].
    pub form: &'static str,
    pub cause: GenerateCause,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenerateCause {
    /// The base tuple has no bytes.
    Base(EncodeError),
    /// A value of one operand has no bytes.
    Value {
        operand: usize,
        value: Operand,
        error: EncodeError,
    },
    /// The search encoder left bits to nobody, so their value is a guess.
    Undecided,
    /// The operand's bits depend on another operand.
    Interaction { operand: usize },
    /// No template rule puts the operand's value in its bits.
    Unexplained { operand: usize },
    /// The decoder does not read the instruction's addresses as declared.
    /// `operand` is the first address operand, or the operand count when the
    /// form declares none.
    Address { operand: usize },
}

impl std::fmt::Display for GenerateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "form `{}`: ", self.form)?;
        match &self.cause {
            GenerateCause::Base(error) => write!(f, "the base request has no bytes: {error}"),
            GenerateCause::Value {
                operand,
                value,
                error,
            } => write!(f, "operand {operand} = {value:?} has no bytes: {error}"),
            GenerateCause::Undecided => {
                f.write_str("neither the tables nor the operands decide some bits")
            }
            GenerateCause::Interaction { operand } => {
                write!(f, "operand {operand} shares bits with another")
            }
            GenerateCause::Unexplained { operand } => {
                write!(f, "no rule puts operand {operand} in its bits")
            }
            GenerateCause::Address { operand } => write!(
                f,
                "the addresses do not decode as declared (operand {operand})"
            ),
        }
    }
}

impl std::error::Error for GenerateError {}

/// Why the search encoder's answer cannot be used.
enum Refused {
    Encode(EncodeError),
    Undecided,
}

/// A template generator for one language.
pub struct Generator {
    encoder: Encoder,
    tracer: ConstructorTracer,
}

impl Generator {
    pub fn new(frontend: &RuntimeSleighFrontend) -> anyhow::Result<Self> {
        Ok(Self {
            encoder: Encoder::new(frontend)?,
            tracer: ConstructorTracer::new(frontend)?,
        })
    }

    /// The template of `form`, or why the form cannot have one.
    pub fn derive(&self, form: &Form) -> Result<InstructionTemplate, GenerateError> {
        self.template(form).map_err(|cause| GenerateError {
            form: form.name,
            cause,
        })
    }

    fn template(&self, form: &Form) -> Result<InstructionTemplate, GenerateCause> {
        let base: Vec<Operand> = form
            .domains
            .iter()
            .map(|domain| domain.operand(domain.count() / 3, ADDRESS))
            .collect();
        let base_word = self.word(form, &base).map_err(|refused| match refused {
            Refused::Encode(error) => GenerateCause::Base(error),
            Refused::Undecided => GenerateCause::Undecided,
        })?;
        self.check_addresses(form, base_word)?;

        // Each operand varied alone, and the bits that changed with it.
        let mut samples = Vec::with_capacity(form.domains.len());
        for (operand, domain) in form.domains.iter().enumerate() {
            let mut tuple = base.clone();
            let mut varied = vec![(base[operand].clone(), base_word)];
            for index in sample_indices(domain) {
                tuple[operand] = domain.operand(index, ADDRESS);
                let word = self.word(form, &tuple).map_err(|refused| match refused {
                    Refused::Encode(error) => GenerateCause::Value {
                        operand,
                        value: tuple[operand].clone(),
                        error,
                    },
                    Refused::Undecided => GenerateCause::Undecided,
                })?;
                varied.push((tuple[operand].clone(), word));
            }
            samples.push(varied);
        }
        let owned: Vec<u32> = samples
            .iter()
            .map(|varied| {
                varied
                    .iter()
                    .fold(0, |all, &(_, word)| all | (word ^ base_word))
            })
            .collect();
        let claimed = claimed(&owned).map_err(|operand| GenerateCause::Interaction { operand })?;

        let fields: Vec<Field> = form
            .domains
            .iter()
            .zip(&samples)
            .zip(&owned)
            .enumerate()
            .map(|(operand, ((domain, varied), &bits))| {
                field(domain, varied, bits).ok_or(GenerateCause::Unexplained { operand })
            })
            .collect::<Result<_, _>>()?;
        let template = InstructionTemplate {
            word: base_word & !claimed,
            fields: Cow::Owned(fields),
        };
        check_alone(&template, &base, &samples)?;
        self.check_together(form, &template, &base)?;
        Ok(template)
    }

    /// The search encoder's word for `operands`.
    fn word(&self, form: &Form, operands: &[Operand]) -> Result<u32, Refused> {
        let found = self
            .encoder
            .encode(&form.request(operands), ADDRESS)
            .map_err(Refused::Encode)?;
        if found.unspecified.iter().any(|&bits| bits != 0) {
            return Err(Refused::Undecided);
        }
        let bytes = <[u8; 4]>::try_from(found.bytes).map_err(|bytes| {
            Refused::Encode(EncodeError::Unsupported(format!(
                "{} bytes, not 4",
                bytes.len()
            )))
        })?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn check_addresses(&self, form: &Form, word: u32) -> Result<(), GenerateCause> {
        let declared: Vec<_> = form
            .domains
            .iter()
            .filter_map(|domain| match domain {
                Domain::Address { base, .. } => Some(Some(*base)),
                _ => None,
            })
            .collect();
        let operand = form
            .domains
            .iter()
            .position(|domain| matches!(domain, Domain::Address { .. }))
            .unwrap_or(form.domains.len());
        let mut bytes = word.to_le_bytes().to_vec();
        bytes.resize(4 + WINDOW, 0);
        match self.tracer.witness(&bytes, ADDRESS) {
            Ok(witness) if witness.address_bases == declared => Ok(()),
            _ => Err(GenerateCause::Address { operand }),
        }
    }

    /// The template against tuples that vary every operand.
    fn check_together(
        &self,
        form: &Form,
        template: &InstructionTemplate,
        base: &[Operand],
    ) -> Result<(), GenerateCause> {
        let mut draws = Draws(1);
        for _ in 0..DRAWS {
            let tuple = form.operands(draws.next() % form.count(), ADDRESS);
            match self.word(form, &tuple) {
                Ok(word) if template.encode(&tuple, ADDRESS) == Ok(word) => {}
                Ok(_) => {
                    // The operand whose base value makes them agree.
                    let operand = self.culprit(base, &tuple, |other| {
                        self.word(form, other)
                            .is_ok_and(|word| template.encode(other, ADDRESS) == Ok(word))
                    });
                    return Err(GenerateCause::Interaction { operand });
                }
                Err(Refused::Undecided) => return Err(GenerateCause::Undecided),
                Err(Refused::Encode(error)) => {
                    let operand =
                        self.culprit(base, &tuple, |other| self.word(form, other).is_ok());
                    // A form with no operand has only its base tuple.
                    let value = tuple.get(operand).cloned();
                    return Err(match value {
                        Some(value) => GenerateCause::Value {
                            operand,
                            value,
                            error,
                        },
                        None => GenerateCause::Base(error),
                    });
                }
            }
        }
        Ok(())
    }

    /// The first operand of `tuple` whose base value makes `holds` true, or the
    /// last one.
    fn culprit(
        &self,
        base: &[Operand],
        tuple: &[Operand],
        holds: impl Fn(&[Operand]) -> bool,
    ) -> usize {
        (0..tuple.len())
            .find(|&operand| {
                let mut other = tuple.to_vec();
                other[operand] = base[operand].clone();
                holds(&other)
            })
            .unwrap_or_else(|| tuple.len().saturating_sub(1))
    }
}

/// Every operand's bits together, or the first operand that owns a bit an
/// earlier one does.
fn claimed(owned: &[u32]) -> Result<u32, usize> {
    owned
        .iter()
        .enumerate()
        .try_fold(0, |all, (operand, &bits)| {
            if all & bits == 0 {
                Ok(all | bits)
            } else {
                Err(operand)
            }
        })
}

/// The template against every word that varied one operand.
fn check_alone(
    template: &InstructionTemplate,
    base: &[Operand],
    samples: &[Vec<(Operand, u32)>],
) -> Result<(), GenerateCause> {
    for (operand, varied) in samples.iter().enumerate() {
        let mut tuple = base.to_vec();
        for (value, word) in varied {
            tuple[operand] = value.clone();
            if template.encode(&tuple, ADDRESS) != Ok(*word) {
                return Err(GenerateCause::Unexplained { operand });
            }
        }
    }
    Ok(())
}

/// The values to try for one operand: all of a small domain; else both ends of
/// each range, the powers of two in from each end, and a fixed draw.
fn sample_indices(domain: &Domain) -> BTreeSet<u64> {
    let count = domain.count();
    let ranges = match domain {
        Domain::Integers(ranges)
        | Domain::Address {
            displacements: ranges,
            ..
        } if count > EXHAUSTIVE => ranges,
        _ => return (0..count).collect(),
    };
    let mut indices = BTreeSet::new();
    let mut first = 0;
    for range in ranges.iter() {
        let last = first + range.count() - 1;
        indices.extend([first, last]);
        let mut step = 1;
        while step < range.count() {
            indices.extend([first + step, last - step]);
            step *= 2;
        }
        first = last + 1;
    }
    let mut draws = Draws(0);
    indices.extend((0..DRAWS).map(|_| draws.next() % count));
    indices
}

/// The field that writes every sample's value into the operand's `bits`.
fn field(domain: &Domain, samples: &[(Operand, u32)], bits: u32) -> Option<Field> {
    let reproduces = |field: &Field| {
        samples
            .iter()
            .all(|(value, word)| field.place(value, ADDRESS) == Some(word & bits))
    };
    match *domain {
        Domain::Registers(names) => {
            // The number's bits are the owned ones, packed low first.
            let runs = merge(positions(bits).enumerate().map(|(k, to)| (k as u8, to)));
            let number = |name: &str| {
                samples.iter().find_map(|(value, word)| match value {
                    Operand::Register(found) if found == name => Some(gather(&runs, *word) as u32),
                    _ => None,
                })
            };
            let numbers = names
                .iter()
                .map(|&name| Some((name, number(name)?)))
                .collect::<Option<Vec<_>>>()?;
            let field = Field::Register {
                names: Cow::Owned(numbers),
                runs: Cow::Owned(runs),
            };
            reproduces(&field).then_some(field)
        }
        Domain::Integers(ranges) => {
            let values = numbers(samples, |_| 0)?;
            let signed = ranges.iter().any(|range| range.min < 0);
            [(0, false), (0, true), (1, false), (1, true)]
                .into_iter()
                .find_map(|(bias, invert)| {
                    let width = if signed { width(ranges, bias) } else { 64 };
                    let field = Field::Integer {
                        domain: Cow::Borrowed(ranges),
                        bias,
                        signed,
                        invert,
                        runs: Cow::Owned(runs_of(&values, bits, bias, invert, width)?),
                    };
                    reproduces(&field).then_some(field)
                })
        }
        Domain::Address {
            base,
            displacements,
        } => {
            let values = numbers(samples, |_| base.of(ADDRESS))?;
            let width = width(displacements, 0);
            let field = Field::Address {
                base,
                domain: Cow::Borrowed(displacements),
                runs: Cow::Owned(runs_of(&values, bits, 0, false, width)?),
            };
            reproduces(&field).then_some(field)
        }
    }
}

/// Each sample as the number its field encodes: the immediate, or the target
/// less `origin`.
fn numbers(samples: &[(Operand, u32)], origin: impl Fn(u64) -> u64) -> Option<Vec<(i64, u32)>> {
    samples
        .iter()
        .map(|(value, word)| match value {
            Operand::Immediate(value) => Some((*value, *word)),
            Operand::Address(target) => Some((target.wrapping_sub(origin(*target)) as i64, *word)),
            Operand::Register(_) => None,
        })
        .collect()
}

/// For each of the operand's bits, the one bit of `value - bias` among the
/// lowest `width` that equals it in every sample.
fn runs_of(
    values: &[(i64, u32)],
    bits: u32,
    bias: i64,
    invert: bool,
    width: u32,
) -> Option<Vec<BitRun>> {
    let flip = if invert { u64::MAX } else { 0 };
    let pairs = positions(bits)
        .map(|to| {
            let mut matching = (0..width).filter(|&from| {
                values.iter().all(|&(value, word)| {
                    let stored = value.wrapping_sub(bias) as u64 ^ flip;
                    (stored >> from) & 1 == u64::from((word >> to) & 1)
                })
            });
            let from = matching.next()?;
            matching.next().is_none().then_some((from as u8, to))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(merge(pairs))
}

/// The smallest two's-complement width that holds every `value - bias` of
/// `ranges`.
fn width(ranges: &[Range], bias: i64) -> u32 {
    let mut width = 1;
    for range in ranges {
        let last = range.nth(range.count() - 1);
        for end in [range.min, last] {
            let end = i128::from(end) - i128::from(bias);
            while end < -(1 << (width - 1)) || end >= 1 << (width - 1) {
                width += 1;
            }
        }
    }
    width.min(64)
}

/// The set bits of `bits`, lowest first.
fn positions(bits: u32) -> impl Iterator<Item = u8> {
    (0..32).filter(move |at| bits >> at & 1 == 1)
}

/// Runs for `(value bit, word bit)` pairs given in order of word bit.
fn merge(pairs: impl IntoIterator<Item = (u8, u8)>) -> Vec<BitRun> {
    let mut runs: Vec<BitRun> = Vec::new();
    for (from, to) in pairs {
        match runs.last_mut() {
            Some(run) if run.from + run.len == from && run.to + run.len == to => run.len += 1,
            _ => runs.push(BitRun { from, to, len: 1 }),
        }
    }
    runs
}

/// SplitMix64: any fixed sequence will do.
struct Draws(u64);

impl Draws {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bit_two_operands_own_is_refused() {
        assert_eq!(claimed(&[0x1f, 0, 0x3e0]), Ok(0x3ff));
        assert_eq!(claimed(&[0x1f, 0x3e0, 0x20]), Err(2));
    }
}
