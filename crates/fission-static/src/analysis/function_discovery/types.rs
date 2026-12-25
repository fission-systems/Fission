#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionDiscoveryReport {
    /// Instructions the linear sweep decoded.
    pub decoded_instruction_count: usize,
    /// Decodes discovery issued to the SLEIGH frontend, the sweep's included.
    /// Each pass after the sweep reuses its instructions, so this stays close
    /// to `decoded_instruction_count`.
    pub decode_count: usize,
    pub call_target_count: usize,
    pub jump_target_count: usize,
    pub accepted_function_count: usize,
    pub unsupported_runtime: bool,
    /// Functions whose control flow explains every path, so their end is known.
    pub extent_closed_count: usize,
    /// Functions walked whose end stayed unknown.
    pub extent_open_count: usize,
}

/// A function start a scan found, with the mode it was found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FunctionStartCandidate {
    pub(super) address: u64,
    /// Found as the architecture's alternate code mode (Thumb): a pattern set
    /// it, or the pointer to it carried the ABI's mode bit.
    pub(super) low_bit_mode: bool,
}
