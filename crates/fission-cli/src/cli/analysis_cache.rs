//! Turns the persistent analysis cache on for one command.
//!
//! `fission_core::analysis_cache` stays off unless a host enables it. The CLI
//! is that host: a command that analyses a program asks for the store once,
//! before it loads anything, and bounds the store's size when it is done.
//!
//! The cache changes how long a command takes and nothing it prints: a
//! stored answer is served only under a key that covers the executable, the
//! configuration, the resources and the whole loaded program. Setting
//! `FISSION_BENCHMARK_NO_CACHE=1` turns it off, and so does `--benchmark`;
//! `FISSION_ANALYSIS_CACHE_DIR` moves it (`docs/ANALYSIS_CACHE.md`).

use fission_core::analysis_cache::{self, HostInputs};
use std::sync::OnceLock;

use crate::cli::ParsedInvocation;

/// Why the store is off for this process; `None` while it is on.
static REFUSAL: OnceLock<Option<String>> = OnceLock::new();

/// Whether `invocation` analyses a program. The commands that only describe
/// the tool itself never read the store, so they do not pay for opening it.
fn analyses_a_program(invocation: &ParsedInvocation) -> bool {
    match invocation {
        ParsedInvocation::OneShot(_)
        | ParsedInvocation::Script(_)
        | ParsedInvocation::Debug(_)
        | ParsedInvocation::Db(_)
        | ParsedInvocation::Sandbox(_)
        | ParsedInvocation::Verify(_)
        | ParsedInvocation::DecompDir(_)
        | ParsedInvocation::Call(_)
        | ParsedInvocation::Evidence(_)
        | ParsedInvocation::Fuzz(_)
        | ParsedInvocation::Boot(_) => true,
        ParsedInvocation::ResourcesStatus { .. }
        | ParsedInvocation::ResourcesNotices { .. }
        | ParsedInvocation::Schema(_)
        | ParsedInvocation::Skill(_)
        | ParsedInvocation::Runtime(_)
        | ParsedInvocation::Mcp(_)
        | ParsedInvocation::Languages(_)
        | ParsedInvocation::Model(_)
        | ParsedInvocation::Api(_)
        | ParsedInvocation::Compile(_) => false,
    }
}

/// Enable the store for this process, unless the environment or the command
/// line selects inputs a stored answer could not be matched against.
pub(crate) fn begin(invocation: &ParsedInvocation) {
    let refusal = if analyses_a_program(invocation) {
        let mut resource_overrides = Vec::new();
        if fission_core::resource_roots::cli_resource_bundle_root().is_some() {
            resource_overrides.push("--resource-root");
        }
        // `FISSION_SIGNATURE_PATH` is refused by name before this is read.
        if !fission_core::resource_roots::user_signature_dirs().is_empty() {
            resource_overrides.push("--signature-path");
        }
        // `--benchmark` reports how long the analysis took.
        let measurement = match invocation {
            ParsedInvocation::OneShot(args) if args.benchmark => Some("--benchmark"),
            _ => None,
        };
        match analysis_cache::ambient_environment(&HostInputs {
            resource_overrides,
            measurement,
        }) {
            Ok(store) => {
                analysis_cache::enable(store);
                None
            }
            Err(refusal) => Some(refusal.to_string()),
        }
    } else {
        Some("this command analyses no program".to_string())
    };
    let _ = REFUSAL.set(refusal);
}

/// Bound the store after a command that added to it.
pub(crate) fn finish() {
    if let Some(store) = analysis_cache::active() {
        if store.counters().stores > 0 {
            store.maintain(analysis_cache::DEFAULT_MAX_BYTES);
        }
    }
}

/// One line for `--verbose`: where the store is, or why it is off.
pub(crate) fn describe() -> String {
    match analysis_cache::active() {
        Some(store) => format!("on ({})", store.root().display()),
        None => match REFUSAL.get() {
            Some(Some(reason)) => format!("off ({reason})"),
            _ => "off".to_string(),
        },
    }
}

/// One line for `--verbose` at the end of a command: what the store served.
pub(crate) fn summary() -> Option<String> {
    let counters = analysis_cache::active()?.counters();
    Some(format!(
        "{} reused, {} computed, {} stored",
        counters.hits, counters.misses, counters.stores
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::OneShotArgs;

    #[test]
    fn only_a_command_that_analyses_a_program_asks_for_the_store() {
        assert!(analyses_a_program(&ParsedInvocation::OneShot(
            OneShotArgs::default()
        )));
        let describe_the_tool = [
            ParsedInvocation::ResourcesStatus {
                json: true,
                verbose: false,
                verify: false,
            },
            ParsedInvocation::ResourcesNotices { json: false },
            ParsedInvocation::Mcp(Default::default()),
        ];
        for invocation in &describe_the_tool {
            assert!(!analyses_a_program(invocation));
        }
    }
}
