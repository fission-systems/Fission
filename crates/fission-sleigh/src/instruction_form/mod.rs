//! Instruction templates: a fixed word and, for each operand, where its value
//! goes, derived from the SLEIGH tables.

use crate::runtime::{Alias, Base, InstructionRequest, Operand};

mod generate;
mod proof;
mod source;
mod template;

pub use generate::{GenerateCause, GenerateError, Generator};
pub use proof::{ProofFailure, Prover, Regions, Why, ADDRESSES};
pub use source::{render_table, TableHeader};
pub use template::{BitRun, Field, InstructionTemplate, Range, TemplateError};

/// The values one operand of a form takes, in a fixed order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Domain {
    Registers(&'static [&'static str]),
    Integers(&'static [Range]),
    /// Targets, as signed displacements from `base`.
    Address {
        base: Base,
        displacements: &'static [Range],
    },
}

impl Domain {
    pub fn count(&self) -> u64 {
        match self {
            Self::Registers(names) => names.len() as u64,
            Self::Integers(ranges)
            | Self::Address {
                displacements: ranges,
                ..
            } => ranges.iter().map(Range::count).sum(),
        }
    }

    /// The operand at `index`, below [`Domain::count`], for an instruction at
    /// `address`.
    pub fn operand(&self, index: u64, address: u64) -> Operand {
        match *self {
            Self::Registers(names) => Operand::Register(names[index as usize].to_string()),
            Self::Integers(ranges) => Operand::Immediate(number(ranges, index)),
            Self::Address {
                base,
                displacements,
            } => Operand::Address(
                base.of(address)
                    .wrapping_add(number(displacements, index) as u64),
            ),
        }
    }
}

/// The number at `index` of the ranges laid end to end.
fn number(ranges: &[Range], mut index: u64) -> i64 {
    for range in ranges {
        if index < range.count() {
            return range.nth(index);
        }
        index -= range.count();
    }
    panic!("index past the domain")
}

/// One instruction form: how it is written and what its operands may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Form {
    /// How errors and tables name it.
    pub name: &'static str,
    pub mnemonic: &'static str,
    /// As [`InstructionRequest::syntax`].
    pub syntax: &'static str,
    pub domains: &'static [Domain],
    pub aliases: &'static [Alias<'static>],
}

impl Form {
    /// How many operand tuples the form has.
    pub fn count(&self) -> u64 {
        self.domains.iter().map(Domain::count).product()
    }

    /// The tuple at `index`, below [`Form::count`]; the last operand changes
    /// fastest.
    pub fn operands(&self, mut index: u64, address: u64) -> Vec<Operand> {
        let mut operands: Vec<Operand> = self
            .domains
            .iter()
            .rev()
            .map(|domain| {
                let operand = domain.operand(index % domain.count(), address);
                index /= domain.count();
                operand
            })
            .collect();
        operands.reverse();
        operands
    }

    /// The bases of the form's address operands, as a decode reports them.
    fn address_bases(&self) -> Vec<Option<Base>> {
        self.domains
            .iter()
            .filter_map(|domain| match domain {
                Domain::Address { base, .. } => Some(Some(*base)),
                _ => None,
            })
            .collect()
    }

    /// The request that writes `operands` in this form.
    pub fn request<'a>(&'a self, operands: &'a [Operand]) -> InstructionRequest<'a> {
        InstructionRequest {
            mnemonic: self.mnemonic,
            syntax: self.syntax,
            operands,
            accept_aliases: self.aliases,
        }
    }
}
