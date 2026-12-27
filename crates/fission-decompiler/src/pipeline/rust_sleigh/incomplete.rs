//! Why a lifted function does not hold all of its instructions.
//!
//! The decode recoveries keep what could be lifted, because a partial function
//! is still worth reading. It must never pass for the whole one, so the
//! recovery records what is missing and the record travels with the result:
//! a warning heading the printed code, a field in structured output, and a
//! refusal to claim equivalence in `verify`.

use fission_midend_core::ir::OutputLanguage;
use fission_sleigh::runtime::FunctionLiftError;
use serde::Serialize;

/// Why instructions are missing from a lift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteLiftCause {
    /// An instruction did not decode.
    DecodeError,
    /// An instruction's SLEIGH constructor is `unimpl`: there is no p-code
    /// for what it does.
    UnimplementedInstruction,
    /// The byte or instruction budget ran out before the function ended.
    DecodeLimit,
    /// The render was retried without following indirect branches.
    IndirectBranchesNotFollowed,
}

/// What a partial lift leaves out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IncompleteLift {
    pub cause: IncompleteLiftCause,
    /// The instruction that could not be lifted, when one is known.
    #[serde(
        serialize_with = "serialize_hex_address",
        skip_serializing_if = "Option::is_none"
    )]
    pub address: Option<u64>,
    /// One sentence saying why, and what is missing.
    pub message: String,
}

fn serialize_hex_address<S: serde::Serializer>(
    address: &Option<u64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match address {
        Some(address) => serializer.serialize_str(&format!("0x{address:x}")),
        None => serializer.serialize_none(),
    }
}

/// A failed function lift, reduced to what the recoveries need to know.
#[derive(Debug, Clone)]
pub(crate) struct LiftFailure {
    pub message: String,
    /// The instruction that did not decode or has no p-code.
    pub address: Option<u64>,
    /// Its mnemonic when it decodes but its constructor is `unimpl`.
    pub unimplemented: Option<String>,
}

impl LiftFailure {
    pub(crate) fn new(message: String, at: Option<&FunctionLiftError>) -> Self {
        Self {
            message,
            address: at.map(|error| error.address),
            unimplemented: at
                .and_then(FunctionLiftError::unimplemented_mnemonic)
                .map(str::to_string),
        }
    }
}

impl IncompleteLift {
    /// The record for a recovery from `failure`; `missing` says what the
    /// recovered lift leaves out.
    pub(crate) fn recovered(failure: &LiftFailure, missing: &str) -> Self {
        let (cause, reason) = match (&failure.unimplemented, failure.address) {
            (Some(mnemonic), Some(address)) => (
                IncompleteLiftCause::UnimplementedInstruction,
                format!("`{mnemonic}` at 0x{address:x} has no p-code semantics (SLEIGH unimpl)"),
            ),
            _ => (IncompleteLiftCause::DecodeError, failure.message.clone()),
        };
        Self {
            cause,
            address: failure.address,
            message: format!("{reason}; {missing}"),
        }
    }

    pub(crate) fn instruction_limit(limit: usize) -> Self {
        Self {
            cause: IncompleteLiftCause::DecodeLimit,
            address: None,
            message: format!(
                "the decode stopped at the {limit}-instruction limit; the rest of the function \
                 is not lifted"
            ),
        }
    }

    pub(crate) fn byte_limit(function_size: usize, limit: usize) -> Self {
        Self {
            cause: IncompleteLiftCause::DecodeLimit,
            address: None,
            message: format!(
                "the function is {function_size} bytes and the decode limit is {limit}; the \
                 rest is not lifted"
            ),
        }
    }

    /// A function's straight-line flow falls off its decoded boundary into
    /// the next function (`target`), which the lift does not include.
    pub(crate) fn fallthrough_into_function(target: u64) -> Self {
        Self {
            cause: IncompleteLiftCause::DecodeLimit,
            address: Some(target),
            message: format!(
                "the function falls through into 0x{target:x}; the continuation is not lifted"
            ),
        }
    }

    /// A function of unknown size was still running where the decode window
    /// ends.
    pub(crate) fn window_limit(window: usize) -> Self {
        Self {
            cause: IncompleteLiftCause::DecodeLimit,
            address: None,
            message: format!(
                "the function's size is unknown and it runs past the {window}-byte decode \
                 window; the rest is not lifted"
            ),
        }
    }

    pub(crate) fn indirect_branches_not_followed() -> Self {
        Self {
            cause: IncompleteLiftCause::IndirectBranchesNotFollowed,
            address: None,
            message: "the render was retried without following indirect branches; the code only \
                      they reach is missing"
                .to_string(),
        }
    }

    /// The warning line that heads the printed code, as a comment in
    /// `language`.
    pub(crate) fn warning_comment(&self, language: OutputLanguage) -> String {
        let marker = match language {
            OutputLanguage::Python => "#",
            OutputLanguage::LlvmIr => ";",
            OutputLanguage::C | OutputLanguage::Go | OutputLanguage::Rust => "//",
        };
        let message = self.message.replace(['\n', '\r'], " ");
        format!("{marker} WARNING: incomplete function: {message}\n")
    }
}
