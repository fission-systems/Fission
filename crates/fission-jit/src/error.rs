//! Why the engine could not install or run a block.

use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum JitError {
    #[error("the JIT does not run on this host")]
    UnsupportedHost,
    #[error("a code slab of {requested} bytes is larger than the {max} direct jumps can span")]
    SlabTooLarge { requested: usize, max: usize },
    #[error("the host refused {0} bytes of memory for compiled code")]
    AllocFailed(usize),
    #[error("the host refused to change the protection of the code slab")]
    ProtectFailed,
    #[error("the code slab is full ({requested} bytes needed, {remaining} left)")]
    SlabFull { requested: usize, remaining: usize },
    #[error("the block at guest PC 0x{0:X} has no instructions")]
    EmptyBlock(u64),
    #[error("a block is already installed at guest PC 0x{0:X}; flush before replacing code")]
    AlreadyInstalled(u64),
    #[error("no block is installed at guest PC 0x{0:X}")]
    NotInstalled(u64),
}
