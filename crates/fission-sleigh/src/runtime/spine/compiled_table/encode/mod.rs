//! Turning a mnemonic and operands into bytes with the constructors the decoder
//! uses (COMP-07).

mod bits;
mod solve;
mod syntax;

/// An operand of a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operand {
    Register(String),
    Immediate(i64),
    /// A branch or address target.
    Address(u64),
}

/// An instruction to encode.
#[derive(Debug, Clone, Copy)]
pub struct InstructionRequest<'a> {
    pub mnemonic: &'a str,
    /// The whole operand syntax as the decoder prints it, punctuation and
    /// keywords included, with `{}` where an operand goes. An operand may also
    /// be written out.
    pub syntax: &'a str,
    pub operands: &'a [Operand],
    /// Mnemonics the normal decoder may read the bytes back as instead.
    pub accept_aliases: &'a [&'a str],
}
