//! The bounds on what one file can make the analysis read, keep or print.

/// The longest safetensors header that is read, as in the reference reader.
pub const SAFETENSORS_HEADER_BYTES: u64 = 100_000_000;
/// The longest string that is kept.
pub const STORED_STRING_BYTES: u64 = 16 * 1024 * 1024;
/// The longest file-derived string that is printed, after escaping.
pub const PRINTED_STRING_BYTES: usize = 4 * 1024;
/// The longest name that is classified, such as an imported module or a key.
pub const CLASSIFIED_NAME_BYTES: usize = 4 * 1024;
/// The most tensors described by one file.
pub const TENSORS: u64 = 1_000_000;
/// The most metadata entries described by one file.
pub const METADATA_ENTRIES: u64 = 1_000_000;
/// The most elements in one array.
pub const ARRAY_ELEMENTS: u64 = 1_000_000;
/// The most dimensions of one tensor.
pub const TENSOR_RANK: u32 = 32;
/// The deepest nesting that is followed.
pub const NESTING_DEPTH: u32 = 64;
/// The most pickle opcodes walked to decide whether a file is a pickle.
pub const SIGNATURE_OPCODES: u64 = 100_000;
/// The most protobuf fields walked for the ONNX signature.
pub const SIGNATURE_FIELDS: u64 = 100_000;
/// The most protobuf fields walked to find an ONNX model that the signature
/// does not claim.
pub const UNCLAIMED_FIELDS: u64 = 5_000_000;
/// The most GGUF records that are read: metadata entries, tensors and the
/// strings and arrays inside arrays, all together.
pub const GGUF_RECORDS: u64 = 10_000_000;
/// The most pickle opcodes walked to find a reading of a file that its
/// signatures do not show: a second one, or a pickle they do not claim.
pub const POLYGLOT_OPCODES: u64 = 5_000_000;
