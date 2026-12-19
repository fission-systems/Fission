//! What the concrete interpreter has been *independently checked* to compute.
//!
//! This is the [`SemanticBackend::Concrete`] column of the userop capability matrix
//! (`fission-pcode-ir`'s `BackendIntrinsicCapabilities`). It says nothing about any other backend:
//! the symbolic shadow, the abstract domains, the optimizer and `fission-dir` each keep their own
//! column, and none of them reads this one.
//!
//! The list is **evidence, not intent**. Each name was reached by the host-CPU oracle
//! (`tests/native_differential`, ADR 0017, ledger: `docs/validation/2026-12-18-pcode-plus-p0-1e-userop-oracle-ledger.md`)
//! and met all of:
//!
//! 1. every compared case agreed with the CPU (`compared == agreed`; a single known divergence
//!    excludes the name),
//! 2. in at least one case the zero-answer variant no longer agreed (the answer was observed and
//!    right: `witnessed > 0`),
//! 3. no case failed to compare because the userop had no handler (`unanswered == 0`; one encoding
//!    form being checked says nothing about a form that is unanswered), and
//! 4. the userop has an output (a state diff cannot witness one that has none).
//!
//! `native_differential` re-checks every entry on each x86-64 run, so an entry that stops
//! agreeing, loses its witness or loses its handler fails that test; the list cannot go stale
//! quietly. The reverse is not enforced: a name missing here is merely not claimed.
//!
//! Scope of a claim: a userop **name** under one exact **language id**, on the states the harness
//! generates (curated, constructor-directed and random), not a proof for all inputs. Entries are
//! filed under the exact id, never the `x86` family: the evidence says nothing about 32-bit x86
//! or any other ISA.

use fission_pcode_ir::{BackendIntrinsicCapabilities, ImplementationAvailability, SemanticBackend};

/// The Ghidra language id the x86-64 oracle run lifts under.
pub const ORACLE_X86_64_LANGUAGE_ID: &str = "x86:LE:64:default";

/// Userops the host CPU witnessed on the concrete interpreter, for [`ORACLE_X86_64_LANGUAGE_ID`].
/// Sorted and unique; see the module docs for the admission rule.
pub const CONCRETE_VERIFIED_X86_64_USEROPS: &[&str] = &[
    "aesdec",
    "aesimc",
    "aeskeygenassist",
    "blendpd",
    "blendps",
    "divpd",
    "divps",
    "dppd",
    "extractps",
    "insertps",
    "maxpd",
    "maxps",
    "minpd",
    "minps",
    "movmskpd",
    "movmskps",
    "pabsb",
    "pabsd",
    "packssdw",
    "packsswb",
    "packusdw",
    "paddsb",
    "paddusw",
    "pblendw",
    "phaddd",
    "phaddsw",
    "phaddw",
    "phminposuw",
    "phsubd",
    "phsubsw",
    "phsubw",
    "pmaddubsw",
    "pmaddwd",
    "pmovsxbd",
    "pmovsxbq",
    "pmovsxbw",
    "pmovsxdq",
    "pmovsxwd",
    "pmovsxwq",
    "pmovzxbd",
    "pmovzxbq",
    "pmovzxbw",
    "pmovzxdq",
    "pmovzxwd",
    "pmovzxwq",
    "pmuldq",
    "pmulhrsw",
    "pmulhw",
    "pmulld",
    "psadbw",
    "pshufb",
    "pshufhw",
    "pshuflw",
    "psignb",
    "psignd",
    "psllw",
    "psraw",
    "psubsw",
    "psubusb",
    "roundpd",
    "roundps",
    "roundsd",
    "roundss",
    "sqrtpd",
    "sqrtps",
    "vdivpd_avx",
    "vpackssdw_avx",
    "vpackuswb_avx",
    "vpaddsb_avx",
    "vpaddsw_avx",
    "vpand_avx",
    "vpandn_avx",
    "vpcmpgtd_avx",
    "vpcmpgtw_avx",
    "vpmaddubsw_avx",
    "vpmaddwd_avx",
    "vpmaxsd_avx",
    "vpmaxuw_avx",
    "vpminsw_avx",
    "vpminuw_avx",
    "vpmuldq_avx",
    "vpmulhw_avx",
    "vpmulld_avx",
    "vpsadbw_avx",
    "vpslld_avx",
    "vpsrad_avx",
    "vpsravd_avx2",
    "vpsraw_avx",
    "vpsrldq_avx",
    "vpsubsw_avx",
    "vpsubusw_avx",
    "vpunpckhqdq_avx",
    "vpunpckhwd_avx",
    "vpunpcklqdq_avx",
    "vshufps_avx",
    "vsubpd_avx",
];

/// The concrete-interpreter capability column: `Verified` for each name above under the exact
/// x86-64 language id, nothing else.
#[must_use]
pub fn concrete_verified_capabilities() -> BackendIntrinsicCapabilities {
    let mut caps = BackendIntrinsicCapabilities::new();
    for name in CONCRETE_VERIFIED_X86_64_USEROPS {
        caps.register(
            SemanticBackend::Concrete,
            ORACLE_X86_64_LANGUAGE_ID,
            *name,
            ImplementationAvailability::Verified {
                backend: SemanticBackend::Concrete,
            },
        )
        .expect("a Concrete entry names the Concrete backend");
    }
    caps
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_loader::loader::BinaryLoadSpec;

    #[test]
    fn the_list_is_sorted_and_unique() {
        assert!(
            CONCRETE_VERIFIED_X86_64_USEROPS
                .windows(2)
                .all(|pair| pair[0] < pair[1]),
            "keep the list sorted and free of duplicates"
        );
    }

    /// A name that is not a userop of the language it is filed under would be a claim about
    /// nothing; the table of the `.sla` is the authority for what the language has.
    #[test]
    fn every_entry_is_a_userop_of_its_language() {
        let spec = BinaryLoadSpec::new("ELF", 0, ORACLE_X86_64_LANGUAGE_ID, "gcc", "unit-test");
        let table =
            fission_sleigh::runtime::userop_map_for_load_spec(&spec).expect("x86-64 userop table");
        let known: std::collections::BTreeSet<&str> = table.values().map(String::as_str).collect();
        for name in CONCRETE_VERIFIED_X86_64_USEROPS {
            assert!(known.contains(name), "`{name}` is not an x86-64 userop");
        }
    }

    /// The names the oracle also saw unanswered, with a divergence, or without an output are not
    /// claimed: this is the negative control for the admission rule.
    #[test]
    fn names_with_counter_evidence_are_not_claimed() {
        for excluded in [
            "mpsadbw",
            "pmulhuw",
            "psignw", // one encoding form unanswered
            "dpps",   // diverged from the CPU in some cases
            "LOCK",
            "UNLOCK",
            "XACQUIRE",
            "XRELEASE", // no output
            "blendvpd",
            "pcmpistri", // no handler
        ] {
            assert!(
                !CONCRETE_VERIFIED_X86_64_USEROPS.contains(&excluded),
                "`{excluded}` has counter-evidence and must not be Verified"
            );
        }
    }

    #[test]
    fn verified_on_concrete_only_and_only_under_the_exact_language_id() {
        let caps = concrete_verified_capabilities();
        for backend in SemanticBackend::ALL {
            assert_eq!(
                caps.any_verified_on(backend),
                backend == SemanticBackend::Concrete,
                "{backend}"
            );
        }
        assert!(caps.supports_verified_on(
            SemanticBackend::Concrete,
            ORACLE_X86_64_LANGUAGE_ID,
            "aesdec"
        ));
        // Not the 32-bit language, not the family, not another backend, not a missing name.
        for language in ["x86:LE:32:default", "x86", "AARCH64:LE:64:v8A"] {
            assert!(
                !caps.supports_verified_on(SemanticBackend::Concrete, language, "aesdec"),
                "{language}"
            );
        }
        for backend in SemanticBackend::ALL {
            if backend != SemanticBackend::Concrete {
                assert!(!caps.supports_verified_on(backend, ORACLE_X86_64_LANGUAGE_ID, "aesdec"));
            }
        }
        assert!(!caps.supports_verified_on(
            SemanticBackend::Concrete,
            ORACLE_X86_64_LANGUAGE_ID,
            "dpps"
        ));
    }
}
