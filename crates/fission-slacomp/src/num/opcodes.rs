// Modified for Fission from kuna's decompiler/crates/kuna-num/src/opcodes.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
//! P-code operations, names and marshaling, from `decompiler/cpp/opcodes.{hh,cc}`.
//!
//! Names retain the SLEIGH aliases `BUILD`, `DELAY_SLOT`, `LABEL` and
//! `CROSSBUILD`. `ZPULL` and `SPULL` use their canonical names. [`get_opcode`]
//! matches exact, case-sensitive names and rejects `BLANK` and `UNUSED1`.
//! [`get_opname`] panics for the [`OpCode::CPUI_MAX`] sentinel.
//!
//! [`OpcodeDecoder`] and [`OpcodeEncoder`] extend the base XML and packed
//! formats here, where `OpCode` is defined: XML stores names, while packed
//! streams store positive signed integers.

use crate::base::error::SlaResult;
use crate::base::marshal::{AttributeId, Decoder, Encoder, PackedEncode, XmlEncode};

/// \brief The op-code defining a specific p-code operation (PcodeOp)
///
/// These break up into categories:
///   - Branching operations
///   - Load and Store
///   - Comparison operations
///   - Arithmetic operations
///   - Logical operations
///   - Extension and truncation operations
#[allow(non_camel_case_types)]
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OpCode {
    /// Copy one operand to another
    CPUI_COPY = 1,
    /// Load from a pointer into a specified address space
    CPUI_LOAD = 2,
    /// Store at a pointer into a specified address space
    CPUI_STORE = 3,

    /// Always branch
    CPUI_BRANCH = 4,
    /// Conditional branch
    CPUI_CBRANCH = 5,
    /// Indirect branch (jumptable)
    CPUI_BRANCHIND = 6,

    /// Call to an absolute address
    CPUI_CALL = 7,
    /// Call through an indirect address
    CPUI_CALLIND = 8,
    /// User-defined operation
    CPUI_CALLOTHER = 9,
    /// Return from subroutine
    CPUI_RETURN = 10,

    // Integer/bit operations
    /// Integer comparison, equality (==)
    CPUI_INT_EQUAL = 11,
    /// Integer comparison, in-equality (!=)
    CPUI_INT_NOTEQUAL = 12,
    /// Integer comparison, signed less-than (<)
    CPUI_INT_SLESS = 13,
    /// Integer comparison, signed less-than-or-equal (<=)
    CPUI_INT_SLESSEQUAL = 14,
    /// Integer comparison, unsigned less-than (<)
    /// (This also indicates a borrow on unsigned substraction)
    CPUI_INT_LESS = 15,
    /// Integer comparison, unsigned less-than-or-equal (<=)
    CPUI_INT_LESSEQUAL = 16,
    /// Zero extension
    CPUI_INT_ZEXT = 17,
    /// Sign extension
    CPUI_INT_SEXT = 18,
    /// Addition, signed or unsigned (+)
    CPUI_INT_ADD = 19,
    /// Subtraction, signed or unsigned (-)
    CPUI_INT_SUB = 20,
    /// Test for unsigned carry
    CPUI_INT_CARRY = 21,
    /// Test for signed carry
    CPUI_INT_SCARRY = 22,
    /// Test for signed borrow
    CPUI_INT_SBORROW = 23,
    /// Twos complement
    CPUI_INT_2COMP = 24,
    /// Logical/bitwise negation (~)
    CPUI_INT_NEGATE = 25,
    /// Logical/bitwise exclusive-or (^)
    CPUI_INT_XOR = 26,
    /// Logical/bitwise and (&)
    CPUI_INT_AND = 27,
    /// Logical/bitwise or (|)
    CPUI_INT_OR = 28,
    /// Left shift (<<)
    CPUI_INT_LEFT = 29,
    /// Right shift, logical (>>)
    CPUI_INT_RIGHT = 30,
    /// Right shift, arithmetic (>>)
    CPUI_INT_SRIGHT = 31,
    /// Integer multiplication, signed and unsigned (*)
    CPUI_INT_MULT = 32,
    /// Integer division, unsigned (/)
    CPUI_INT_DIV = 33,
    /// Integer division, signed (/)
    CPUI_INT_SDIV = 34,
    /// Remainder/modulo, unsigned (%)
    CPUI_INT_REM = 35,
    /// Remainder/modulo, signed (%)
    CPUI_INT_SREM = 36,

    /// Boolean negate (!)
    CPUI_BOOL_NEGATE = 37,
    /// Boolean exclusive-or (^^)
    CPUI_BOOL_XOR = 38,
    /// Boolean and (&&)
    CPUI_BOOL_AND = 39,
    /// Boolean or (||)
    CPUI_BOOL_OR = 40,

    // Floating point operations
    /// Floating-point comparison, equality (==)
    CPUI_FLOAT_EQUAL = 41,
    /// Floating-point comparison, in-equality (!=)
    CPUI_FLOAT_NOTEQUAL = 42,
    /// Floating-point comparison, less-than (<)
    CPUI_FLOAT_LESS = 43,
    /// Floating-point comparison, less-than-or-equal (<=)
    CPUI_FLOAT_LESSEQUAL = 44,
    // Slot 45 is currently unused
    /// Not-a-number test (NaN)
    CPUI_FLOAT_NAN = 46,

    /// Floating-point addition (+)
    CPUI_FLOAT_ADD = 47,
    /// Floating-point division (/)
    CPUI_FLOAT_DIV = 48,
    /// Floating-point multiplication (*)
    CPUI_FLOAT_MULT = 49,
    /// Floating-point subtraction (-)
    CPUI_FLOAT_SUB = 50,
    /// Floating-point negation (-)
    CPUI_FLOAT_NEG = 51,
    /// Floating-point absolute value (abs)
    CPUI_FLOAT_ABS = 52,
    /// Floating-point square root (sqrt)
    CPUI_FLOAT_SQRT = 53,

    /// Convert an integer to a floating-point
    CPUI_FLOAT_INT2FLOAT = 54,
    /// Convert between different floating-point sizes
    CPUI_FLOAT_FLOAT2FLOAT = 55,
    /// Round towards zero
    CPUI_FLOAT_TRUNC = 56,
    /// Round towards +infinity
    CPUI_FLOAT_CEIL = 57,
    /// Round towards -infinity
    CPUI_FLOAT_FLOOR = 58,
    /// Round towards nearest
    CPUI_FLOAT_ROUND = 59,

    // Internal opcodes for simplification. Not
    // typically generated in a direct translation.

    // Data-flow operations
    /// Phi-node operator
    CPUI_MULTIEQUAL = 60,
    /// Copy with an indirect effect
    CPUI_INDIRECT = 61,
    /// Concatenate
    CPUI_PIECE = 62,
    /// Truncate
    CPUI_SUBPIECE = 63,

    /// Cast from one data-type to another
    CPUI_CAST = 64,
    /// Index into an array ([])
    CPUI_PTRADD = 65,
    /// Drill down to a sub-field  (->)
    CPUI_PTRSUB = 66,
    /// Look-up a \e segmented address
    CPUI_SEGMENTOP = 67,
    /// Recover a value from the \e constant \e pool
    CPUI_CPOOLREF = 68,
    /// Allocate a new object (new)
    CPUI_NEW = 69,
    /// Insert a bit-range
    CPUI_INSERT = 70,
    /// Extract an unsigned bit-range
    CPUI_ZPULL = 71,
    /// Count the 1-bits
    CPUI_POPCOUNT = 72,
    /// Count the leading 0-bits
    CPUI_LZCOUNT = 73,
    /// Extract a signed bit-range
    CPUI_SPULL = 74,

    /// Value indicating the end of the op-code values
    CPUI_MAX = 75,
}

impl OpCode {
    /// Convert a raw integer to the matching OpCode (the Rust face of C++
    /// `(OpCode)val` casts on decoded values).
    ///
    /// Returns `None` for any value that is not an actual operation: out of
    /// range, the unused name-table slots 0 (`"BLANK"`) and 45 (`"UNUSED1"`),
    /// and the `CPUI_MAX` sentinel.  C++ happily materializes `(OpCode)0` /
    /// `(OpCode)45` (in-range but nameless enum values that no encoder ever
    /// produces); Rust cannot represent them, so they map to `None` and the
    /// decode protocol rejects them as a bad opcode.
    pub fn from_i32(val: i32) -> Option<OpCode> {
        Some(match val {
            1 => OpCode::CPUI_COPY,
            2 => OpCode::CPUI_LOAD,
            3 => OpCode::CPUI_STORE,
            4 => OpCode::CPUI_BRANCH,
            5 => OpCode::CPUI_CBRANCH,
            6 => OpCode::CPUI_BRANCHIND,
            7 => OpCode::CPUI_CALL,
            8 => OpCode::CPUI_CALLIND,
            9 => OpCode::CPUI_CALLOTHER,
            10 => OpCode::CPUI_RETURN,
            11 => OpCode::CPUI_INT_EQUAL,
            12 => OpCode::CPUI_INT_NOTEQUAL,
            13 => OpCode::CPUI_INT_SLESS,
            14 => OpCode::CPUI_INT_SLESSEQUAL,
            15 => OpCode::CPUI_INT_LESS,
            16 => OpCode::CPUI_INT_LESSEQUAL,
            17 => OpCode::CPUI_INT_ZEXT,
            18 => OpCode::CPUI_INT_SEXT,
            19 => OpCode::CPUI_INT_ADD,
            20 => OpCode::CPUI_INT_SUB,
            21 => OpCode::CPUI_INT_CARRY,
            22 => OpCode::CPUI_INT_SCARRY,
            23 => OpCode::CPUI_INT_SBORROW,
            24 => OpCode::CPUI_INT_2COMP,
            25 => OpCode::CPUI_INT_NEGATE,
            26 => OpCode::CPUI_INT_XOR,
            27 => OpCode::CPUI_INT_AND,
            28 => OpCode::CPUI_INT_OR,
            29 => OpCode::CPUI_INT_LEFT,
            30 => OpCode::CPUI_INT_RIGHT,
            31 => OpCode::CPUI_INT_SRIGHT,
            32 => OpCode::CPUI_INT_MULT,
            33 => OpCode::CPUI_INT_DIV,
            34 => OpCode::CPUI_INT_SDIV,
            35 => OpCode::CPUI_INT_REM,
            36 => OpCode::CPUI_INT_SREM,
            37 => OpCode::CPUI_BOOL_NEGATE,
            38 => OpCode::CPUI_BOOL_XOR,
            39 => OpCode::CPUI_BOOL_AND,
            40 => OpCode::CPUI_BOOL_OR,
            41 => OpCode::CPUI_FLOAT_EQUAL,
            42 => OpCode::CPUI_FLOAT_NOTEQUAL,
            43 => OpCode::CPUI_FLOAT_LESS,
            44 => OpCode::CPUI_FLOAT_LESSEQUAL,
            46 => OpCode::CPUI_FLOAT_NAN,
            47 => OpCode::CPUI_FLOAT_ADD,
            48 => OpCode::CPUI_FLOAT_DIV,
            49 => OpCode::CPUI_FLOAT_MULT,
            50 => OpCode::CPUI_FLOAT_SUB,
            51 => OpCode::CPUI_FLOAT_NEG,
            52 => OpCode::CPUI_FLOAT_ABS,
            53 => OpCode::CPUI_FLOAT_SQRT,
            54 => OpCode::CPUI_FLOAT_INT2FLOAT,
            55 => OpCode::CPUI_FLOAT_FLOAT2FLOAT,
            56 => OpCode::CPUI_FLOAT_TRUNC,
            57 => OpCode::CPUI_FLOAT_CEIL,
            58 => OpCode::CPUI_FLOAT_FLOOR,
            59 => OpCode::CPUI_FLOAT_ROUND,
            60 => OpCode::CPUI_MULTIEQUAL,
            61 => OpCode::CPUI_INDIRECT,
            62 => OpCode::CPUI_PIECE,
            63 => OpCode::CPUI_SUBPIECE,
            64 => OpCode::CPUI_CAST,
            65 => OpCode::CPUI_PTRADD,
            66 => OpCode::CPUI_PTRSUB,
            67 => OpCode::CPUI_SEGMENTOP,
            68 => OpCode::CPUI_CPOOLREF,
            69 => OpCode::CPUI_NEW,
            70 => OpCode::CPUI_INSERT,
            71 => OpCode::CPUI_ZPULL,
            72 => OpCode::CPUI_POPCOUNT,
            73 => OpCode::CPUI_LZCOUNT,
            74 => OpCode::CPUI_SPULL,
            _ => return None,
        })
    }
}

/// Wire names indexed by opcode value, including the reserved slots.
#[rustfmt::skip]
static OPCODE_NAME: [&str; 75] = [
    "BLANK", "COPY", "LOAD", "STORE",
    "BRANCH", "CBRANCH", "BRANCHIND", "CALL",
    "CALLIND", "CALLOTHER", "RETURN", "INT_EQUAL",
    "INT_NOTEQUAL", "INT_SLESS", "INT_SLESSEQUAL", "INT_LESS",
    "INT_LESSEQUAL", "INT_ZEXT", "INT_SEXT", "INT_ADD",
    "INT_SUB", "INT_CARRY", "INT_SCARRY", "INT_SBORROW",
    "INT_2COMP", "INT_NEGATE", "INT_XOR", "INT_AND",
    "INT_OR", "INT_LEFT", "INT_RIGHT", "INT_SRIGHT",
    "INT_MULT", "INT_DIV", "INT_SDIV", "INT_REM",
    "INT_SREM", "BOOL_NEGATE", "BOOL_XOR", "BOOL_AND",
    "BOOL_OR", "FLOAT_EQUAL", "FLOAT_NOTEQUAL", "FLOAT_LESS",
    "FLOAT_LESSEQUAL", "UNUSED1", "FLOAT_NAN", "FLOAT_ADD",
    "FLOAT_DIV", "FLOAT_MULT", "FLOAT_SUB", "FLOAT_NEG",
    "FLOAT_ABS", "FLOAT_SQRT", "INT2FLOAT", "FLOAT2FLOAT",
    "TRUNC", "CEIL", "FLOOR", "ROUND",
    "BUILD", "DELAY_SLOT", "PIECE", "SUBPIECE", "CAST",
    "LABEL", "CROSSBUILD", "SEGMENTOP", "CPOOLREF", "NEW",
    "INSERT", "ZPULL", "POPCOUNT", "LZCOUNT", "SPULL",
];

const _: () = assert!(OPCODE_NAME.len() == OpCode::CPUI_MAX as usize);

/// Return an opcode's wire name. The `CPUI_MAX` sentinel panics.
pub fn get_opname(opc: OpCode) -> &'static str {
    OPCODE_NAME[opc as usize] // cast: enum discriminant (1..=74 for real ops) as index
}

// ---------------------------------------------------------------------------
// Opcode marshaling protocol (C++ Decoder::readOpcode / Encoder::writeOpcode)
// ---------------------------------------------------------------------------

/// The C++ `Decoder::readOpcode` virtuals, layered onto the concrete
/// `kuna-base` decoders (see module docs for why this is an extension trait
/// rather than part of `Decoder` itself).
pub trait OpcodeDecoder: Decoder {
    /// \brief Read the current attribute as a p-code OpCode
    /// (C++ `readOpcode(void)`).
    fn read_opcode(&mut self) -> SlaResult<OpCode>;

    /// \brief Find the specific attribute in the current element and return
    /// it as an OpCode (C++ `readOpcode(AttributeId &)`).
    fn read_opcode_id(&mut self, attrib_id: &AttributeId) -> SlaResult<OpCode>;
}

/// The C++ `Encoder::writeOpcode` virtual, layered onto the concrete
/// `kuna-base` encoders.
pub trait OpcodeEncoder: Encoder {
    /// \brief Write a p-code operation opcode into the encoding, associating
    /// it with the given annotation (C++ `writeOpcode`).
    fn write_opcode(&mut self, attrib_id: &AttributeId, opc: OpCode);
}

impl OpcodeEncoder for XmlEncode<'_> {
    fn write_opcode(&mut self, attrib_id: &AttributeId, opc: OpCode) {
        // C++ writes get_opname(opc) without xml_escape; opcode names contain
        // no escapable characters, so writeString's escaping is the identity
        // and the emitted bytes are identical.
        self.write_string(attrib_id, get_opname(opc).as_bytes());
    }
}

impl OpcodeEncoder for PackedEncode<'_> {
    fn write_opcode(&mut self, attrib_id: &AttributeId, opc: OpCode) {
        // C++: writeHeader(ATTRIBUTE, id) + writeInteger(SIGNEDINT_POSITIVE,
        // opc) — byte-identical to writeSignedInteger for a non-negative
        // value.
        self.write_signed_integer(attrib_id, opc as i64); // cast: enum discriminant, non-negative
    }
}
