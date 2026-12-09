//! Shared, explicitly shaped vector metadata for HIR/PreHIR
//! types. A vector's lane domain is independent of its byte carrier.
//! Nothing here classifies an arbitrary 128-bit integer or aggregate as a
//! vector; the caller must have recovered actual lane evidence first.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LaneType {
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
}

impl LaneType {
    /// Stable lane-domain identifier for semantic fingerprints and diagnostics.
    pub const fn tag(self) -> u8 {
        match self {
            Self::I8 => 0,
            Self::I16 => 1,
            Self::I32 => 2,
            Self::I64 => 3,
            Self::F32 => 4,
            Self::F64 => 5,
        }
    }
    pub const fn name(self) -> &'static str {
        match self {
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
        }
    }
    pub const fn bytes(self) -> usize {
        match self {
            Self::I8 => 1,
            Self::I16 => 2,
            Self::I32 | Self::F32 => 4,
            Self::I64 | Self::F64 => 8,
        }
    }
    pub const fn is_float(self) -> bool {
        matches!(self, Self::F32 | Self::F64)
    }
    pub const fn mask_lane(self) -> Self {
        match self {
            Self::F32 => Self::I32,
            Self::F64 => Self::I64,
            lane => lane,
        }
    }
}

/// A fixed-length short or wide SIMD type, with exact lane shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VectorType {
    lane: LaneType,
    lanes: u8,
}
impl VectorType {
    pub const fn new(lane: LaneType, lanes: u8) -> Option<Self> {
        if matches!(lane.bytes() * lanes as usize, 8 | 16 | 32 | 64) {
            Some(Self { lane, lanes })
        } else {
            None
        }
    }
    pub const fn lane(self) -> LaneType {
        self.lane
    }
    pub const fn lanes(self) -> usize {
        self.lanes as usize
    }
    pub const fn bytes(self) -> usize {
        self.lane.bytes() * self.lanes()
    }
    pub const fn mask_type(self) -> Self {
        Self {
            lane: self.lane.mask_lane(),
            lanes: self.lanes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vector_type_validates_exact_shape_and_keeps_mask_lane_width() {
        let ty = VectorType::new(LaneType::F32, 16).unwrap();
        assert_eq!(ty.bytes(), 64);
        assert_eq!(ty.mask_type(), VectorType::new(LaneType::I32, 16).unwrap());
        assert!(VectorType::new(LaneType::F64, 0).is_none());
        assert!(VectorType::new(LaneType::F32, 3).is_none());
        assert!(VectorType::new(LaneType::I64, 16).is_none());
    }
}
