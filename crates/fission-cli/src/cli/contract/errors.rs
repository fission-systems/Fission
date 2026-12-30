//! Error kinds, the stable error-code registry, and exit-code mapping.

use serde_json::{Value, json};

/// Coarse class of a failure; each kind has one exit code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Failed,
    Usage,
    Input,
    Partial,
    Timeout,
    Environment,
    Internal,
}

impl ErrorKind {
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Failed => 1,
            Self::Usage => 2,
            Self::Input => 3,
            Self::Partial => 4,
            Self::Timeout => 5,
            Self::Environment => 6,
            Self::Internal => 70,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Usage => "usage",
            Self::Input => "input",
            Self::Partial => "partial",
            Self::Timeout => "timeout",
            Self::Environment => "environment",
            Self::Internal => "internal",
        }
    }
}

/// One entry of the append-only error-code registry.
pub struct CodeInfo {
    pub code: &'static str,
    pub kind: ErrorKind,
    pub retryable: bool,
    pub summary: &'static str,
}

/// Stable error codes. Codes are never renamed or reused; add new ones.
pub const ERROR_CODES: &[CodeInfo] = &[
    CodeInfo {
        code: "usage_error",
        kind: ErrorKind::Usage,
        retryable: false,
        summary: "Invalid arguments or option combination.",
    },
    CodeInfo {
        code: "json_required",
        kind: ErrorKind::Usage,
        retryable: false,
        summary: "--contract v1 needs the command's own --json flag.",
    },
    CodeInfo {
        code: "input_not_found",
        kind: ErrorKind::Input,
        retryable: false,
        summary: "The input path does not exist or cannot be read.",
    },
    CodeInfo {
        code: "input_unsupported_format",
        kind: ErrorKind::Input,
        retryable: false,
        summary: "The input is not a supported executable format.",
    },
    CodeInfo {
        code: "resource_root_missing",
        kind: ErrorKind::Environment,
        retryable: false,
        summary: "Required resources (signatures, detectors) were not found.",
    },
    CodeInfo {
        code: "function_timeout",
        kind: ErrorKind::Timeout,
        retryable: true,
        summary: "A configured time limit was reached before a result was produced.",
    },
    CodeInfo {
        code: "all_items_failed",
        kind: ErrorKind::Failed,
        retryable: false,
        summary: "A batch ran but every requested item failed; data lists them.",
    },
    CodeInfo {
        code: "partial_failure",
        kind: ErrorKind::Partial,
        retryable: false,
        summary: "Some batch items failed, a function was only partly lifted, or a model file only partly analyzed, and --fail-on-partial was given (or skill installation failed in part); data has all.",
    },
    CodeInfo {
        code: "output_not_json",
        kind: ErrorKind::Failed,
        retryable: false,
        summary: "The command succeeded but its stdout was not JSON.",
    },
    CodeInfo {
        code: "internal_panic",
        kind: ErrorKind::Internal,
        retryable: false,
        summary: "The command terminated abnormally (panic or crash).",
    },
    CodeInfo {
        code: "function_not_found",
        kind: ErrorKind::Input,
        retryable: false,
        summary: "No discovered function has the requested name or covers the requested address.",
    },
    CodeInfo {
        code: "function_ambiguous",
        kind: ErrorKind::Input,
        retryable: false,
        summary: "The requested name stands for several function addresses; pass --addr.",
    },
    CodeInfo {
        code: "address_unmapped",
        kind: ErrorKind::Input,
        retryable: false,
        summary: "The requested address has no stored bytes in any mapped section.",
    },
    CodeInfo {
        code: "quality_budget_exceeded",
        kind: ErrorKind::Failed,
        retryable: false,
        summary: "A sandbox run exceeded a quality budget (unmodelled libc or syscalls); the report was still printed.",
    },
    CodeInfo {
        code: "provider_unavailable",
        kind: ErrorKind::Environment,
        retryable: false,
        summary: "A debug provider could not be used: its manifest, digest or handshake.",
    },
    CodeInfo {
        code: "provider_failed",
        kind: ErrorKind::Failed,
        retryable: true,
        summary: "A debug provider crashed, timed out or broke the protocol.",
    },
    CodeInfo {
        code: "input_is_model",
        kind: ErrorKind::Input,
        retryable: false,
        summary: "The input is a model file, not a program; inspect it with `model`.",
    },
    CodeInfo {
        code: "input_not_a_model",
        kind: ErrorKind::Input,
        retryable: false,
        summary: "`model` was given a file that is no model format, nor one that a model file comes in.",
    },
    CodeInfo {
        code: "unclassified",
        kind: ErrorKind::Failed,
        retryable: false,
        summary: "The command failed with an error that has no specific code yet.",
    },
];

pub fn lookup(code: &str) -> Option<&'static CodeInfo> {
    ERROR_CODES.iter().find(|info| info.code == code)
}

/// The registry as JSON, for `fission_cli schema --error-codes`.
pub fn registry_json() -> Value {
    let codes: Vec<Value> = ERROR_CODES
        .iter()
        .map(|info| {
            json!({
                "code": info.code,
                "kind": info.kind.as_str(),
                "exit_code": info.kind.exit_code(),
                "retryable": info.retryable,
                "summary": info.summary,
            })
        })
        .collect();
    json!({ "contract": super::CONTRACT_ID, "error_codes": codes })
}

/// A file read initiated for user-supplied input, preserving its I/O source.
#[derive(Debug)]
pub(crate) struct InputFileReadError(std::io::Error);

impl std::fmt::Display for InputFileReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for InputFileReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// How the error for a member that cannot be selected starts. The hint for a
/// member that is a model file looks for it.
pub(crate) const MEMBER_SELECTION_FAILED: &str = "failed to select member";

pub(crate) fn mark_input_read_error(error: std::io::Error) -> anyhow::Error {
    anyhow::Error::new(InputFileReadError(error))
}

pub(crate) fn mark_input_read_io_error(error: std::io::Error) -> std::io::Error {
    let kind = error.kind();
    std::io::Error::new(kind, InputFileReadError(error))
}

/// A `--fail-on-budget` sandbox run went over its HLE or opcode budget.
///
/// Carried as a typed error so the code does not depend on the message text.
#[derive(Debug)]
pub(crate) struct QualityBudgetExceeded(pub String);

impl std::fmt::Display for QualityBudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for QualityBudgetExceeded {}

/// A `--name` selector that did not resolve to exactly one function.
/// An address that no mapped section stores bytes for. Carried inside the
/// `io::Error` a byte-reading command returns, so it classifies as
/// `address_unmapped` instead of `unclassified`.
#[derive(Debug)]
pub(crate) struct AddressUnmapped(pub String);

impl std::fmt::Display for AddressUnmapped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AddressUnmapped {}

/// No discovered function covers an address a function-scoped command was
/// given (`disasm --function --addr`). Carried inside the `io::Error` the
/// command returns, so it classifies as `function_not_found`: before it was an
/// `io::ErrorKind::NotFound`, which reads as a missing input path.
#[derive(Debug)]
pub(crate) struct FunctionNotFoundAt(pub u64);

impl std::fmt::Display for FunctionNotFoundAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "No function found at address 0x{:x}", self.0)
    }
}

impl std::error::Error for FunctionNotFoundAt {}

#[derive(Debug)]
pub(crate) struct FunctionSelectorError(pub crate::cli::oneshot::NameLookupError);

impl std::fmt::Display for FunctionSelectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for FunctionSelectorError {}

/// Pick a registry code for an error raised inside the CLI.
///
/// Classification is by error type first and message text second. Text
/// matching is a stopgap until each source returns a typed error; anything
/// unrecognised maps to `unclassified` rather than guessing.
pub fn classify_error(error: &anyhow::Error) -> &'static str {
    let input_read = error.chain().any(|cause| {
        cause.downcast_ref::<InputFileReadError>().is_some()
            || cause
                .downcast_ref::<std::io::Error>()
                .and_then(|io| io.get_ref())
                .is_some_and(|inner| inner.downcast_ref::<InputFileReadError>().is_some())
    });
    if input_read
        && error.chain().any(|cause| {
            cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                matches!(
                    io.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::IsADirectory
                )
            })
        })
    {
        return "input_not_found";
    }

    for cause in error.chain() {
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            // `io::Error::source` skips the wrapped error itself, so the
            // chain never yields it; look inside explicitly, and before the
            // error kind, which says nothing about what was not found.
            if let Some(inner) = io.get_ref() {
                if inner.downcast_ref::<AddressUnmapped>().is_some() {
                    return "address_unmapped";
                }
                if inner.downcast_ref::<FunctionNotFoundAt>().is_some() {
                    return "function_not_found";
                }
            }
        }
        if cause.downcast_ref::<AddressUnmapped>().is_some() {
            return "address_unmapped";
        }
        if cause.downcast_ref::<FunctionNotFoundAt>().is_some() {
            return "function_not_found";
        }
    }
    if let Some(selector) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<FunctionSelectorError>())
    {
        return match selector.0 {
            crate::cli::oneshot::NameLookupError::NotFound(_) => "function_not_found",
            crate::cli::oneshot::NameLookupError::Ambiguous(..) => "function_ambiguous",
        };
    }
    // Before the message text is looked at: a provider's own words ("timed
    // out", "not found") say nothing about Fission's resources or functions.
    #[cfg(feature = "debugger")]
    if let Some(code) = provider_code(error) {
        return code;
    }
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<QualityBudgetExceeded>().is_some())
    {
        return "quality_budget_exceeded";
    }
    if error.chain().any(|cause| {
        cause
            .downcast_ref::<fission_core::resource_roots::RequiredResourcesMissing>()
            .is_some()
    }) {
        return "resource_root_missing";
    }
    if error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<fission_core::FissionError>(),
            Some(fission_core::FissionError::InputIsModel(_))
        )
    }) {
        return "input_is_model";
    }
    if error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<fission_model::AnalyzeError>(),
            Some(fission_model::AnalyzeError::NotAModel)
        )
    }) {
        return "input_not_a_model";
    }
    let by_text = classify_message(&format!("{error:#}"));
    if by_text != "unclassified" {
        return by_text;
    }
    // The loader is the only owner of `FissionError::Loader`: it means the bytes
    // could not be turned into a binary (unknown magic, truncated header, a range
    // outside the file). That is a property of the input, whatever the wording.
    let loader_rejected = error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<fission_core::FissionError>(),
            Some(fission_core::FissionError::Loader(_))
        )
    });
    if loader_rejected {
        "input_unsupported_format"
    } else {
        "unclassified"
    }
}

/// The code of a broken or unusable debug provider anywhere in `error`,
/// also one a debugger error carries inside an `io::Error`.
#[cfg(feature = "debugger")]
pub(crate) fn provider_code(error: &anyhow::Error) -> Option<&'static str> {
    use fission_provider::{ErrorClass, ProviderError};
    error.chain().find_map(|cause| {
        let provider = cause.downcast_ref::<ProviderError>().or_else(|| {
            cause
                .downcast_ref::<std::io::Error>()?
                .get_ref()?
                .downcast_ref::<ProviderError>()
        })?;
        Some(match provider.class {
            ErrorClass::Unavailable => "provider_unavailable",
            ErrorClass::Failed => "provider_failed",
        })
    })
}

pub(crate) fn classify_message(message: &str) -> &'static str {
    let lower = message.to_lowercase();
    if lower.contains("does not exist") || lower.contains("is not a directory") {
        "input_not_found"
    } else if lower.contains("not in recognized object file format")
        || lower.contains("unknown file magic")
        || lower.contains("unrecognized input format")
        || lower.contains("unsupported binary format")
    {
        "input_unsupported_format"
    } else if lower.contains("preview_timeout") || lower.contains("timed out") {
        "function_timeout"
    } else if lower.contains("resource")
        && (lower.contains("not found") || lower.contains("missing"))
    {
        "resource_root_missing"
    } else {
        "unclassified"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_distinct_and_documented() {
        let kinds = [
            ErrorKind::Failed,
            ErrorKind::Usage,
            ErrorKind::Input,
            ErrorKind::Partial,
            ErrorKind::Timeout,
            ErrorKind::Environment,
            ErrorKind::Internal,
        ];
        let codes: Vec<i32> = kinds.iter().map(|kind| kind.exit_code()).collect();
        assert_eq!(codes, vec![1, 2, 3, 4, 5, 6, 70]);
    }

    #[test]
    fn registry_codes_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for info in ERROR_CODES {
            assert!(seen.insert(info.code), "duplicate code {}", info.code);
        }
    }

    #[test]
    fn classifies_the_observed_messages() {
        assert_eq!(
            classify_message("binary path does not exist: C:\\nope.exe"),
            "input_not_found"
        );
        assert_eq!(
            classify_message("No such file or directory (os error 2)"),
            "unclassified"
        );
        assert_eq!(
            classify_message("not in recognized object file format: Unknown file magic"),
            "input_unsupported_format"
        );
        assert_eq!(
            classify_message("preview_timeout: Rust-Sleigh render timed out after 500ms"),
            "function_timeout"
        );
        assert_eq!(classify_message("something else entirely"), "unclassified");
    }

    #[test]
    fn loader_rejections_are_unsupported_input_not_unclassified() {
        // The loader raises `FissionError::Loader` with these texts for a file that
        // is not a loadable executable; the CLI wraps them in "failed to parse
        // binary". None of them contains a phrase the text classifier knows.
        for message in [
            "UnsupportedFormat: unknown binary format",
            "Binary too small",
            "byte range out of bounds at 0x14",
        ] {
            let error = anyhow::Error::new(fission_core::FissionError::loader(message))
                .context("failed to parse binary `/tmp/x`");
            assert_eq!(
                classify_error(&error),
                "input_unsupported_format",
                "{message}"
            );
        }
    }

    /// Told by type: a path or a file name in the message cannot change the
    /// code.
    #[test]
    fn model_inputs_have_their_own_codes() {
        let refused = anyhow::Error::new(fission_core::FissionError::InputIsModel(
            "input is a gguf model file".into(),
        ))
        .context("cannot load `/tmp/resource not found/x` as a program");
        assert_eq!(classify_error(&refused), "input_is_model");

        let no_model = anyhow::Error::new(fission_model::AnalyzeError::NotAModel)
            .context("`/tmp/does not exist.txt` is not a model file");
        assert_eq!(classify_error(&no_model), "input_not_a_model");

        for code in ["input_is_model", "input_not_a_model"] {
            let info = lookup(code).expect("registered");
            assert_eq!((info.kind, info.retryable), (ErrorKind::Input, false));
        }
    }

    #[test]
    fn a_non_loader_error_stays_unclassified() {
        let error = anyhow::Error::new(fission_core::FissionError::Other("boom".into()));
        assert_eq!(classify_error(&error), "unclassified");
    }

    #[test]
    fn a_sandbox_budget_overrun_has_its_own_code() {
        let error = anyhow::Error::new(QualityBudgetExceeded(
            "HLE quality budget exceeded: hle_misses=5 (max 0)".into(),
        ));
        assert_eq!(classify_error(&error), "quality_budget_exceeded");
        let info = lookup("quality_budget_exceeded").expect("registered");
        assert_eq!(info.kind, ErrorKind::Failed);
    }

    /// A missing SLEIGH spec or Ghidra-data directory is the environment's
    /// fault (exit 6), not the input's, whatever its path happens to read.
    #[test]
    fn missing_required_resources_are_an_environment_error() {
        use fission_core::resource_roots::{RequiredResourceStatus, RequiredResourcesMissing};
        let missing = RequiredResourcesMissing {
            missing: vec![RequiredResourceStatus {
                name: "sleigh_specs",
                path: "/opt/does not exist/sleigh-specs".into(),
                present: false,
            }],
            searched: Vec::new(),
        };
        // The text alone reads as a missing input path.
        assert_eq!(classify_message(&missing.to_string()), "input_not_found");
        let error = anyhow::Error::new(missing).context("span trace:\n  0: run");
        assert_eq!(classify_error(&error), "resource_root_missing");
    }

    #[test]
    fn only_typed_input_reads_are_input_not_found() {
        let unmarked = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::NotFound))
            .context("writing output");
        assert_eq!(classify_error(&unmarked), "unclassified");

        let missing = mark_input_read_error(std::io::Error::from(std::io::ErrorKind::NotFound))
            .context("opening binary");
        assert_eq!(classify_error(&missing), "input_not_found");

        let directory = anyhow::Error::new(mark_input_read_io_error(std::io::Error::from(
            std::io::ErrorKind::IsADirectory,
        )));
        assert_eq!(classify_error(&directory), "input_not_found");
    }

    #[test]
    fn wrapped_selector_and_budget_errors_keep_their_codes() {
        let not_found = anyhow::Error::new(FunctionSelectorError(
            crate::cli::oneshot::NameLookupError::NotFound("missing".into()),
        ))
        .context("span trace:\n  0: run");
        assert_eq!(classify_error(&not_found), "function_not_found");

        let ambiguous = anyhow::Error::new(FunctionSelectorError(
            crate::cli::oneshot::NameLookupError::Ambiguous("dup".into(), vec![0x1000, 0x2000]),
        ))
        .context("span trace:\n  0: run");
        assert_eq!(classify_error(&ambiguous), "function_ambiguous");

        let budget =
            anyhow::Error::new(QualityBudgetExceeded("HLE quality budget exceeded".into()))
                .context("span trace:\n  0: run");
        assert_eq!(classify_error(&budget), "quality_budget_exceeded");
    }

    /// `disasm --function` reports an address no function covers as an
    /// `io::Error`; the code is the function's absence, not a missing path,
    /// even when the error kind is `NotFound`.
    #[test]
    fn a_function_missing_at_an_address_is_not_a_missing_input() {
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::InvalidInput,
        ] {
            let io = std::io::Error::new(kind, FunctionNotFoundAt(0x500000));
            let error = anyhow::Error::new(io).context("span trace:\n  0: run");
            assert_eq!(classify_error(&error), "function_not_found", "{kind:?}");
        }
        let bare = anyhow::Error::new(FunctionNotFoundAt(0x500000));
        assert_eq!(classify_error(&bare), "function_not_found");
        assert_eq!(
            FunctionNotFoundAt(0x500000).to_string(),
            "No function found at address 0x500000"
        );
    }

    /// `hex` returns the unmapped address as an `io::Error` carrying
    /// `AddressUnmapped`; the code must survive that wrapping and an
    /// `anyhow` context on top of it.
    #[test]
    fn an_unmapped_address_inside_an_io_error_has_its_own_code() {
        let io = std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            AddressUnmapped("0x1 is not inside any mapped section".into()),
        );
        let error = anyhow::Error::new(io).context("span trace:\n  0: run");
        assert_eq!(classify_error(&error), "address_unmapped");

        let bare = anyhow::Error::new(AddressUnmapped("0x1".into()));
        assert_eq!(classify_error(&bare), "address_unmapped");

        let other = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "something else",
        ));
        assert_eq!(classify_error(&other), "unclassified");
        assert_eq!(
            lookup("address_unmapped").expect("registered").kind,
            ErrorKind::Input
        );
    }
}
