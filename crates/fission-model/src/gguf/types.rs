//! The metadata value types and the tensor types of GGUF.

/// The type of a metadata value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ValueType {
    Scalar(Scalar),
    String,
    Array,
}

/// A value type of one fixed size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Scalar {
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    F32,
    Bool,
    U64,
    I64,
    F64,
}

impl ValueType {
    pub(super) fn from_code(code: i32) -> Option<Self> {
        let scalar = match code {
            0 => Scalar::U8,
            1 => Scalar::I8,
            2 => Scalar::U16,
            3 => Scalar::I16,
            4 => Scalar::U32,
            5 => Scalar::I32,
            6 => Scalar::F32,
            7 => Scalar::Bool,
            8 => return Some(Self::String),
            9 => return Some(Self::Array),
            10 => Scalar::U64,
            11 => Scalar::I64,
            12 => Scalar::F64,
            _ => return None,
        };
        Some(Self::Scalar(scalar))
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::String => "string",
            Self::Array => "array",
            Self::Scalar(scalar) => scalar.name(),
        }
    }

    /// The fewest bytes one value takes in a file.
    pub(super) fn min_size(self) -> u64 {
        match self {
            // A length.
            Self::String => 8,
            // An element type and a count.
            Self::Array => 12,
            Self::Scalar(scalar) => scalar.size(),
        }
    }
}

impl Scalar {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::I8 => "i8",
            Self::U16 => "u16",
            Self::I16 => "i16",
            Self::U32 => "u32",
            Self::I32 => "i32",
            Self::F32 => "f32",
            Self::Bool => "bool",
            Self::U64 => "u64",
            Self::I64 => "i64",
            Self::F64 => "f64",
        }
    }

    pub(super) fn size(self) -> u64 {
        match self {
            Self::U8 | Self::I8 | Self::Bool => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
        }
    }
}

/// A tensor type of ggml: `elements` values in a row are stored as a block of
/// `bytes`.
#[derive(Clone, Copy, Debug)]
pub(super) struct TensorType {
    pub(super) name: &'static str,
    pub(super) elements: u64,
    pub(super) bytes: u64,
}

/// The type with this `ggml_type` number. Removed and unassigned numbers have
/// none.
pub(super) fn tensor_type(id: i32) -> Option<TensorType> {
    let (name, elements, bytes) = match id {
        0 => ("f32", 1, 4),
        1 => ("f16", 1, 2),
        2 => ("q4_0", 32, 18),
        3 => ("q4_1", 32, 20),
        6 => ("q5_0", 32, 22),
        7 => ("q5_1", 32, 24),
        8 => ("q8_0", 32, 34),
        9 => ("q8_1", 32, 36),
        10 => ("q2_k", 256, 84),
        11 => ("q3_k", 256, 110),
        12 => ("q4_k", 256, 144),
        13 => ("q5_k", 256, 176),
        14 => ("q6_k", 256, 210),
        15 => ("q8_k", 256, 292),
        16 => ("iq2_xxs", 256, 66),
        17 => ("iq2_xs", 256, 74),
        18 => ("iq3_xxs", 256, 98),
        19 => ("iq1_s", 256, 50),
        20 => ("iq4_nl", 32, 18),
        21 => ("iq3_s", 256, 110),
        22 => ("iq2_s", 256, 82),
        23 => ("iq4_xs", 256, 136),
        24 => ("i8", 1, 1),
        25 => ("i16", 1, 2),
        26 => ("i32", 1, 4),
        27 => ("i64", 1, 8),
        28 => ("f64", 1, 8),
        29 => ("iq1_m", 256, 56),
        30 => ("bf16", 1, 2),
        34 => ("tq1_0", 256, 54),
        35 => ("tq2_0", 256, 66),
        39 => ("mxfp4", 32, 17),
        40 => ("nvfp4", 64, 36),
        41 => ("q1_0", 128, 18),
        42 => ("q2_0", 64, 18),
        43 => ("f8_e4m3", 1, 1),
        143 => ("ptq1_0", 128, 28),
        _ => return None,
    };
    Some(TensorType {
        name,
        elements,
        bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sizes worked out again from the block layouts of `ggml-common.h`,
    /// where a half-precision scale takes 2 bytes.
    #[test]
    fn block_sizes_follow_the_block_layouts() {
        let half = 2;
        let layouts = [
            (2, half + 32 / 2),
            (3, 2 * half + 32 / 2),
            (6, half + 4 + 32 / 2),
            (7, 2 * half + 4 + 32 / 2),
            (8, half + 32),
            (9, 2 * half + 32),
            (10, 2 * half + 256 / 16 + 256 / 4),
            (11, half + 256 / 8 + 256 / 4 + 12),
            (12, 2 * half + 12 + 256 / 2),
            (13, 2 * half + 12 + 256 / 8 + 256 / 2),
            (14, half + 256 / 16 + 3 * 256 / 4),
            (15, 4 + 256 + 256 / 16 * 2),
            (16, half + 256 / 8 * 2),
            (17, half + 256 / 8 * 2 + 256 / 32),
            (18, half + 3 * (256 / 8)),
            (19, half + 256 / 8 + 256 / 16),
            (20, half + 32 / 2),
            (21, half + 13 * (256 / 32) + 256 / 64),
            (22, half + 256 / 4 + 256 / 16),
            (23, half + 2 + 256 / 64 + 256 / 2),
            (29, 256 / 8 + 256 / 16 + 256 / 32),
            (34, half + 256 / 64 + (256 - 4 * 256 / 64) / 5),
            (35, half + 256 / 4),
            (39, 1 + 32 / 2),
            (40, 64 / 16 + 64 / 2),
            (41, half + 128 / 8),
            (42, half + 64 / 4),
            (143, half + 128 / 64 + (128 - 4 * 128 / 64) / 5),
        ];
        for (id, bytes) in layouts {
            let found = tensor_type(id).expect("a type");
            assert_eq!(found.bytes, bytes, "{}", found.name);
        }
    }

    #[test]
    fn removed_and_unassigned_numbers_have_no_type() {
        for id in [-1, 4, 5, 31, 32, 33, 36, 37, 38, 44, 142, 144, i32::MAX] {
            assert!(tensor_type(id).is_none(), "{id}");
        }
    }
}
