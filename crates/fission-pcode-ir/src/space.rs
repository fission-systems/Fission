//! Address-space ids the lifters assign to register and unique (temporary)
//! varnodes. Two numbering schemes are live (the legacy one and the Rust-Sleigh
//! one), so each class has more than one id.

use crate::pcode::{PcodeBasicBlock, PcodeFunction, Varnode};

pub const UNIQUE_SPACE_ID: u64 = 3;
pub const RUST_SLEIGH_UNIQUE_SPACE_ID: u64 = 2;
pub const REGISTER_SPACE_ID: u64 = 1;
pub const RUST_SLEIGH_REGISTER_SPACE_ID: u64 = 4;
pub const RUST_SLEIGH_ALT_REGISTER_SPACE_ID: u64 = 5;

pub fn is_register_space_id(space_id: u64) -> bool {
    space_id == REGISTER_SPACE_ID
        || space_id == RUST_SLEIGH_REGISTER_SPACE_ID
        || space_id == RUST_SLEIGH_ALT_REGISTER_SPACE_ID
}

pub fn is_unique_space_id(space_id: u64) -> bool {
    space_id == UNIQUE_SPACE_ID || space_id == RUST_SLEIGH_UNIQUE_SPACE_ID
}

pub fn is_register_varnode(vn: &Varnode) -> bool {
    is_register_space_id(vn.space_id)
}

/// Which address-space numbering a p-code function uses.
///
/// Two schemes are live: the legacy builder numbers registers 1 and
/// temporaries 3, while the Rust-Sleigh runtime numbers temporaries 2 and
/// registers 4/5. Space 3 is the collision (legacy unique, runtime RAM), so a
/// consumer that needs to know whether a non-constant varnode is an address
/// takes this classification from the function rather than comparing a space
/// id to 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcodeSpaceNumbering {
    RustSleigh,
    Legacy,
    Unknown,
}

impl PcodeSpaceNumbering {
    /// Classify a function from the non-constant spaces its varnodes use.
    pub fn detect(func: &PcodeFunction) -> Self {
        let mut numbering = Self::Unknown;
        for block in &func.blocks {
            numbering = numbering.observe_block(block);
            if numbering == Self::RustSleigh {
                return numbering;
            }
        }
        numbering
    }

    /// Classify a single basic block. Used when only a block is available;
    /// callers with the whole function should prefer [`Self::detect`].
    pub fn detect_block(block: &PcodeBasicBlock) -> Self {
        Self::Unknown.observe_block(block)
    }

    fn observe_block(self, block: &PcodeBasicBlock) -> Self {
        let mut numbering = self;
        for op in &block.ops {
            for vn in op.output.iter().chain(op.inputs.iter()) {
                if vn.is_constant {
                    continue;
                }
                match vn.space_id {
                    RUST_SLEIGH_UNIQUE_SPACE_ID
                    | RUST_SLEIGH_REGISTER_SPACE_ID
                    | RUST_SLEIGH_ALT_REGISTER_SPACE_ID => return Self::RustSleigh,
                    REGISTER_SPACE_ID => numbering = Self::Legacy,
                    _ => {}
                }
            }
        }
        numbering
    }

    pub fn is_register_space(self, space_id: u64) -> bool {
        match self {
            Self::RustSleigh => matches!(
                space_id,
                RUST_SLEIGH_REGISTER_SPACE_ID | RUST_SLEIGH_ALT_REGISTER_SPACE_ID
            ),
            Self::Legacy => space_id == REGISTER_SPACE_ID,
            Self::Unknown => is_register_space_id(space_id),
        }
    }

    pub fn is_temporary_space(self, space_id: u64) -> bool {
        match self {
            Self::RustSleigh => space_id == RUST_SLEIGH_UNIQUE_SPACE_ID,
            Self::Legacy => space_id == UNIQUE_SPACE_ID,
            Self::Unknown => false,
        }
    }

    /// Whether a non-constant varnode in `space_id` can name a code address.
    /// The ambiguous space 3 is an address only under the Rust-Sleigh
    /// numbering and a temporary under the legacy one.
    pub fn is_address_space(self, space_id: u64) -> bool {
        match self {
            Self::RustSleigh => {
                !self.is_register_space(space_id) && space_id != RUST_SLEIGH_UNIQUE_SPACE_ID
            }
            Self::Legacy => !self.is_register_space(space_id) && space_id != UNIQUE_SPACE_ID,
            // With no evidence, space 3 stays unresolved rather than being
            // guessed: callers with a function body can consult definitions
            // (a defined space-3 varnode is a computed temporary; an
            // undefined one may be a minimal function's direct target).
            Self::Unknown => {
                !is_register_space_id(space_id)
                    && space_id != RUST_SLEIGH_UNIQUE_SPACE_ID
                    && space_id != UNIQUE_SPACE_ID
            }
        }
    }
}
