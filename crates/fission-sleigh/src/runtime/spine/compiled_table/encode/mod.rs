//! Turning a mnemonic and operands into bytes with the constructors the decoder
//! uses (COMP-07).
//!
//! The request is matched against constructor display pieces, the pattern and
//! operand bits are written, and the result is read back: the requested
//! constructors are matched against the bytes and printed, and the decoder's
//! own choice must agree. Bytes that do not read back are never returned.

mod assemble;
mod bits;
mod parse;
mod solve;
mod syntax;

use std::collections::{BTreeMap, BTreeSet};

use crate::compiler::{CompiledDisplayPiece as Piece, CompiledOperandDecodeStep as Step};
use crate::runtime::{
    ConstructorKey, ConstructorTracer, DecodedInstruction, RuntimeSleighFrontend,
};

use self::assemble::{operand_of_table, Assembly, Candidate, Leaves, Rejection};
use self::parse::{Goal, Node, Parser};
use self::syntax::{normalized, Reading, Tokens};
use super::{decode_forced, decode_rendered, leaf_patterns};

/// SLEIGH's root table.
const ROOT: &str = "instruction";
/// Zero bytes after an instruction, for the decoder to look into.
const WINDOW: usize = 16;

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

/// Encoded bytes and how the decoder reads them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encoded {
    pub bytes: Vec<u8>,
    /// A mask over `bytes` of the bits neither the tables' patterns nor the
    /// request decided. They are zero. The decoder ignores them, and hardware
    /// may not: AArch64 has fields that should be one.
    pub unspecified: Vec<u8>,
    pub decoded: DecodedInstruction,
}

/// Why a request has no bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    /// No constructor prints this mnemonic.
    UnknownMnemonic(String),
    /// No constructor prints these operands this way.
    NoMatchingSyntax,
    /// A value does not fit its field. `operand` indexes
    /// [`InstructionRequest::operands`], and is their number for a value
    /// written in the syntax.
    NotRepresentable { operand: usize },
    /// The bytes read back as another instruction.
    Shadowed { decoded_as: String },
    /// The encoder cannot solve this form.
    Unsupported(String),
}

impl std::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownMnemonic(mnemonic) => write!(f, "unknown mnemonic `{mnemonic}`"),
            Self::NoMatchingSyntax => f.write_str("no constructor takes these operands"),
            Self::NotRepresentable { operand } => {
                write!(f, "operand {operand} does not fit its field")
            }
            Self::Shadowed { decoded_as } => {
                write!(f, "the bytes read back as `{decoded_as}`")
            }
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
        }
    }
}

impl std::error::Error for EncodeError {}

impl EncodeError {
    /// Keep whichever of two failures says more about the request.
    fn keep(&mut self, other: Self) {
        let rank = |error: &Self| match error {
            Self::Shadowed { .. } => 3,
            Self::NotRepresentable { .. } => 2,
            Self::Unsupported(_) => 1,
            Self::NoMatchingSyntax | Self::UnknownMnemonic(_) => 0,
        };
        if rank(&other) > rank(self) {
            *self = other;
        }
    }
}

/// A root constructor that sets context and recurses into the root table, as
/// AArch64's `:^instruction` does.
struct Wrapper {
    index: usize,
    operands: usize,
    /// The operand that is the recursion.
    inner: usize,
}

impl Wrapper {
    fn wrap(&self, node: &Node) -> Node {
        let goal = |operand| {
            if operand == self.inner {
                Goal::Table(Box::new(node.clone()))
            } else {
                Goal::Unprinted
            }
        };
        Node {
            key: ConstructorKey {
                table: ROOT.to_string(),
                index: self.index,
            },
            goals: (0..self.operands).map(goal).collect(),
        }
    }
}

/// An encoder for one language.
pub struct Encoder {
    tracer: ConstructorTracer,
    /// Each table's reachable constructors, shortest first, then by index.
    orders: BTreeMap<String, Vec<usize>>,
    leaves: Leaves,
    /// Root constructors by the mnemonic their display spells out.
    roots: BTreeMap<String, BTreeSet<usize>>,
    /// Root constructors with an operand in the mnemonic.
    computed: BTreeSet<usize>,
    /// Shortest first, then by index.
    wrappers: Vec<Wrapper>,
}

impl Encoder {
    pub fn new(frontend: &RuntimeSleighFrontend) -> anyhow::Result<Self> {
        let tracer = ConstructorTracer::new(frontend)?;
        let mut orders = BTreeMap::new();
        let mut leaves = Leaves::new();
        for (name, table) in &tracer.compiled().subtables {
            let patterns = leaf_patterns(table);
            let mut order = Vec::new();
            for &index in patterns.keys() {
                if let Some(constructor) = table.constructors.get(index)? {
                    order.push((constructor.minimum_length, index));
                }
            }
            order.sort_unstable();
            let order: Vec<usize> = order.into_iter().map(|(_, index)| index).collect();
            orders.insert(name.clone(), order);
            leaves.insert(name.clone(), patterns);
        }

        let mut roots: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
        let mut computed = BTreeSet::new();
        let mut wrappers = Vec::new();
        let table = tracer
            .compiled()
            .subtables
            .get(ROOT)
            .ok_or_else(|| anyhow::anyhow!("no {ROOT} table"))?;
        for &index in orders.get(ROOT).into_iter().flatten() {
            let Some(constructor) = table.constructors.get(index)? else {
                continue;
            };
            if constructor.is_replace_current_wrapper() {
                let recurses = matches!(
                    constructor.constructor_template.decode_steps.as_slice(),
                    [Step::DescendSubtable { table_name, .. }] if table_name == ROOT
                );
                if let Some(inner) = operand_of_table(constructor, ROOT).filter(|_| recurses) {
                    wrappers.push(Wrapper {
                        index,
                        operands: constructor.constructor_template.handles.len(),
                        inner,
                    });
                }
                continue;
            }
            let pieces = &constructor.display_template.pieces;
            let split = constructor
                .display_template
                .first_whitespace
                .unwrap_or(pieces.len())
                .min(pieces.len());
            let spelled: Option<String> = pieces[..split]
                .iter()
                .map(|piece| match piece {
                    Piece::Literal(text) => Some(text.as_str()),
                    Piece::OperandRef(_) => None,
                })
                .collect();
            match spelled {
                Some(text) => {
                    let text = if pieces.is_empty() {
                        &constructor.mnemonic
                    } else {
                        &text
                    };
                    roots.entry(normalized(text)).or_default().insert(index);
                }
                None => {
                    computed.insert(index);
                }
            }
        }
        Ok(Self {
            tracer,
            orders,
            leaves,
            roots,
            computed,
            wrappers,
        })
    }

    /// Bytes for `request` placed at `address`.
    pub fn encode(
        &self,
        request: &InstructionRequest<'_>,
        address: u64,
    ) -> Result<Encoded, EncodeError> {
        let tokens = Tokens::new(request.mnemonic, request.syntax, request.operands)
            .ok_or(EncodeError::NoMatchingSyntax)?;
        let parser = Parser::new(self.tracer.compiled(), &self.orders, &tokens);
        let spelled = self.roots.get(&normalized(request.mnemonic));
        let mut known = spelled.is_some();
        let mut failure = EncodeError::NoMatchingSyntax;
        // Bytes that read as the request with a number in another form, in
        // case no bytes read as it was written.
        let mut respelled = None;
        let candidates = self.orders.get(ROOT).into_iter().flatten().filter(|index| {
            self.computed.contains(index) || spelled.is_some_and(|set| set.contains(index))
        });
        for &index in candidates {
            let (nodes, mnemonic_matched) = parser.root(ROOT, index);
            known |= mnemonic_matched;
            for node in &nodes {
                match self.realize(node, &tokens, request, address, &mut respelled) {
                    Ok(encoded) => return Ok(encoded),
                    Err(error) => failure.keep(error),
                }
            }
        }
        if let Some(encoded) = respelled {
            return Ok(encoded);
        }
        if !known {
            return Err(EncodeError::UnknownMnemonic(request.mnemonic.to_string()));
        }
        Err(failure)
    }

    /// Write one tree, bare or else under each wrapper in turn.
    fn realize(
        &self,
        node: &Node,
        tokens: &Tokens<'_>,
        request: &InstructionRequest<'_>,
        address: u64,
        respelled: &mut Option<Encoded>,
    ) -> Result<Encoded, EncodeError> {
        let mut failure = match self.write(node, tokens, request, address, respelled) {
            Ok(encoded) => return Ok(encoded),
            Err(error) => error,
        };
        for wrapper in &self.wrappers {
            match self.write(&wrapper.wrap(node), tokens, request, address, respelled) {
                Ok(encoded) => return Ok(encoded),
                Err(error) => failure.keep(error),
            }
        }
        Err(failure)
    }

    /// Write one tree, trying its pattern choices in order.
    fn write(
        &self,
        node: &Node,
        tokens: &Tokens<'_>,
        request: &InstructionRequest<'_>,
        address: u64,
        respelled: &mut Option<Encoded>,
    ) -> Result<Encoded, EncodeError> {
        let reject = |rejection| match rejection {
            Rejection::NotRepresentable { operand } => EncodeError::NotRepresentable {
                operand: operand.unwrap_or(request.operands.len()),
            },
            Rejection::Unsupported(what) => EncodeError::Unsupported(what),
            Rejection::Conflict => EncodeError::NoMatchingSyntax,
        };
        let assembly = Assembly::new(self.tracer.compiled(), &self.leaves, node).map_err(reject)?;
        let mut failure = EncodeError::NoMatchingSyntax;
        for combination in 0..assembly.combinations() {
            let read = assembly
                .build(combination, address)
                .map_err(reject)
                .and_then(|candidate| self.read_back(candidate, tokens, request, address));
            match read {
                Ok((Reading::Exact, encoded)) => return Ok(encoded),
                Ok((Reading::Respelled, encoded)) => {
                    respelled.get_or_insert(encoded);
                }
                Err(error) => failure.keep(error),
            }
        }
        Err(failure)
    }

    fn read_back(
        &self,
        candidate: Candidate,
        tokens: &Tokens<'_>,
        request: &InstructionRequest<'_>,
        address: u64,
    ) -> Result<(Reading, Encoded), EncodeError> {
        let compiled = self.tracer.compiled();
        let length = candidate.bytes.len();
        let mut window = candidate.bytes.clone();
        window.resize(length + WINDOW, 0);

        // The requested constructors, matched against the bytes and printed.
        let Ok(forced) = decode_forced(
            compiled,
            &window,
            address,
            &candidate.root,
            &candidate.forced,
        ) else {
            return Err(EncodeError::NoMatchingSyntax);
        };
        let reading = tokens.reading(&forced.mnemonic, &forced.operands_text);
        let Some(reading) = reading.filter(|_| forced.length == length) else {
            return Err(EncodeError::NoMatchingSyntax);
        };

        // What the processor's decoder makes of them.
        let Ok(decoded) = decode_rendered(compiled, &window, address) else {
            return Err(EncodeError::NoMatchingSyntax);
        };
        let mut wanted = candidate.constructors;
        wanted.sort();
        let same_constructors = self
            .tracer
            .trace(&window, address)
            .is_ok_and(|(mut found, _)| {
                found.sort();
                found == wanted
            });
        let listed = request
            .accept_aliases
            .iter()
            .any(|alias| alias.eq_ignore_ascii_case(&decoded.mnemonic));
        if decoded.length == length && (same_constructors || listed) {
            let encoded = Encoded {
                bytes: candidate.bytes,
                unspecified: candidate.unspecified,
                decoded,
            };
            Ok((reading, encoded))
        } else {
            Err(EncodeError::Shadowed {
                decoded_as: decoded.mnemonic,
            })
        }
    }
}
