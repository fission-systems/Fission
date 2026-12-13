//! What one test case is: its recipe (reproducible from its id alone) and
//! the verdicts it can end in.

use std::fmt;

/// The outcome of one case. Only `Equivalent` is a successful round trip;
/// every other verdict is counted on its own and never as verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Verdict {
    /// The reconstruction printed the same output and exited the same way.
    Equivalent,
    /// It ran to completion and its observable behavior differs.
    SemanticMismatch,
    /// `fission_cli` failed, or did not print a target function as C.
    DecompilationFailure,
    /// The decompiled translation unit did not compile or link.
    RecompilationFailure,
    /// The original program crashed or exited non-zero.
    OriginalExecutionFailure,
    /// The reconstruction crashed or was killed while the original ran clean.
    ReconstructedExecutionFailure,
    /// The reconstruction did not finish within the limits the original met.
    Timeout,
    /// The matrix cell is outside what the harness can execute or reconstruct.
    Unsupported,
    /// The generated program is not usable as a test (no termination within
    /// the budget, nondeterministic output, no generated function, compile
    /// failure of the original).
    InvalidTestCase,
    /// The harness or a tool failed in a way that says nothing about Fission.
    InfrastructureFailure,
}

pub const VERDICTS: [Verdict; 10] = [
    Verdict::Equivalent,
    Verdict::SemanticMismatch,
    Verdict::DecompilationFailure,
    Verdict::RecompilationFailure,
    Verdict::OriginalExecutionFailure,
    Verdict::ReconstructedExecutionFailure,
    Verdict::Timeout,
    Verdict::Unsupported,
    Verdict::InvalidTestCase,
    Verdict::InfrastructureFailure,
];

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Verdict::Equivalent => "Equivalent",
            Verdict::SemanticMismatch => "SemanticMismatch",
            Verdict::DecompilationFailure => "DecompilationFailure",
            Verdict::RecompilationFailure => "RecompilationFailure",
            Verdict::OriginalExecutionFailure => "OriginalExecutionFailure",
            Verdict::ReconstructedExecutionFailure => "ReconstructedExecutionFailure",
            Verdict::Timeout => "Timeout",
            Verdict::Unsupported => "Unsupported",
            Verdict::InvalidTestCase => "InvalidTestCase",
            Verdict::InfrastructureFailure => "InfrastructureFailure",
        }
    }

    pub fn parse(name: &str) -> Option<Verdict> {
        VERDICTS.into_iter().find(|verdict| verdict.name() == name)
    }

    /// A verdict about the decompiler's output behaving differently: what a
    /// minimizer reduces and a localizer explains.
    pub fn is_behavioral_defect(self) -> bool {
        matches!(
            self,
            Verdict::SemanticMismatch | Verdict::ReconstructedExecutionFailure | Verdict::Timeout
        )
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Compiler {
    Gcc,
    Clang,
}

impl Compiler {
    pub fn name(self) -> &'static str {
        match self {
            Compiler::Gcc => "gcc",
            Compiler::Clang => "clang",
        }
    }

    pub fn parse(name: &str) -> Option<Compiler> {
        match name {
            "gcc" => Some(Compiler::Gcc),
            "clang" => Some(Compiler::Clang),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Opt {
    O0,
    O1,
    O2,
    O3,
    Os,
}

impl Opt {
    pub fn name(self) -> &'static str {
        match self {
            Opt::O0 => "O0",
            Opt::O1 => "O1",
            Opt::O2 => "O2",
            Opt::O3 => "O3",
            Opt::Os => "Os",
        }
    }

    pub fn parse(name: &str) -> Option<Opt> {
        match name.trim_start_matches('-') {
            "O0" => Some(Opt::O0),
            "O1" => Some(Opt::O1),
            "O2" => Some(Opt::O2),
            "O3" => Some(Opt::O3),
            "Os" => Some(Opt::Os),
            _ => None,
        }
    }

    pub fn flag(self) -> String {
        format!("-{}", self.name())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub fn name(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
        }
    }

    pub fn parse(name: &str) -> Option<Arch> {
        match name {
            "x86_64" | "x86-64" => Some(Arch::X86_64),
            "aarch64" | "arm64" => Some(Arch::Aarch64),
            _ => None,
        }
    }

    pub fn host() -> Option<Arch> {
        Arch::parse(std::env::consts::ARCH)
    }
}

/// Csmith generation profiles: which language features the generator may
/// use. `scalar` is the baseline; wider profiles are added only once the
/// narrower one is shown to work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Profile {
    /// Integer scalars, globals and calls only: no pointers, arrays,
    /// structs, unions, bit-fields, volatiles or floating point; at most
    /// three functions.
    Scalar,
    /// `scalar` plus pointers and arrays, up to five functions.
    Pointers,
    /// Csmith's defaults (but no `argc`, so runs are deterministic).
    Default,
}

pub const PROFILES: [Profile; 3] = [Profile::Scalar, Profile::Pointers, Profile::Default];

impl Profile {
    pub fn name(self) -> &'static str {
        match self {
            Profile::Scalar => "scalar",
            Profile::Pointers => "pointers",
            Profile::Default => "default",
        }
    }

    pub fn parse(name: &str) -> Option<Profile> {
        PROFILES.into_iter().find(|profile| profile.name() == name)
    }

    /// Csmith's options for the profile (the seed is added separately).
    pub fn csmith_args(self) -> Vec<&'static str> {
        const COMMON: [&str; 1] = ["--no-argc"];
        let mut args: Vec<&'static str> = COMMON.to_vec();
        match self {
            Profile::Scalar => args.extend([
                "--max-funcs",
                "3",
                "--no-pointers",
                "--no-arrays",
                "--no-structs",
                "--no-unions",
                "--no-bitfields",
                "--no-packed-struct",
                "--no-volatiles",
                "--no-float",
            ]),
            Profile::Pointers => args.extend([
                "--max-funcs",
                "5",
                "--no-structs",
                "--no-unions",
                "--no-bitfields",
                "--no-packed-struct",
                "--no-volatiles",
                "--no-float",
            ]),
            Profile::Default => {}
        }
        args
    }
}

/// Everything that determines a case. Its id is the recipe: `reproduce`
/// rebuilds the case from the id alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CaseSpec {
    pub profile: Profile,
    pub seed: u32,
    pub compiler: Compiler,
    pub opt: Opt,
    pub arch: Arch,
    pub stripped: bool,
}

impl CaseSpec {
    /// `scalar-1234-gcc-O0-x86_64-unstripped`
    pub fn id(&self) -> String {
        format!(
            "{}-{}-{}-{}-{}-{}",
            self.profile.name(),
            self.seed,
            self.compiler.name(),
            self.opt.name(),
            self.arch.name(),
            if self.stripped {
                "stripped"
            } else {
                "unstripped"
            }
        )
    }

    pub fn parse(id: &str) -> Result<CaseSpec, String> {
        let parts: Vec<&str> = id.split('-').collect();
        let [profile, seed, compiler, opt, arch, strip] = parts[..] else {
            return Err(format!(
                "case id `{id}` is not <profile>-<seed>-<compiler>-<opt>-<arch>-<stripped|unstripped>"
            ));
        };
        Ok(CaseSpec {
            profile: Profile::parse(profile).ok_or(format!("unknown profile `{profile}`"))?,
            seed: seed.parse().map_err(|_| format!("bad seed `{seed}`"))?,
            compiler: Compiler::parse(compiler).ok_or(format!("unknown compiler `{compiler}`"))?,
            opt: Opt::parse(opt).ok_or(format!("unknown optimization level `{opt}`"))?,
            arch: Arch::parse(arch).ok_or(format!("unknown architecture `{arch}`"))?,
            stripped: match strip {
                "stripped" => true,
                "unstripped" => false,
                other => return Err(format!("`{other}` is neither stripped nor unstripped")),
            },
        })
    }
}

/// The Csmith seed of case `index` of a run with `master` seed: splitmix64,
/// so neighboring master seeds give unrelated cases. Csmith takes a 32-bit
/// seed; the top bit is cleared so it prints the same everywhere.
pub fn case_seed(master: u64, index: u64) -> u32 {
    let mut z = master.wrapping_add(index.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z as u32) & 0x7FFF_FFFF
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_case_id_round_trips() {
        let spec = CaseSpec {
            profile: Profile::Pointers,
            seed: 4_000_000_000 & 0x7FFF_FFFF,
            compiler: Compiler::Clang,
            opt: Opt::Os,
            arch: Arch::X86_64,
            stripped: true,
        };
        assert_eq!(spec.id(), "pointers-1852516352-clang-Os-x86_64-stripped");
        assert_eq!(CaseSpec::parse(&spec.id()), Ok(spec));
    }

    #[test]
    fn malformed_ids_are_rejected_with_the_reason() {
        assert!(
            CaseSpec::parse("scalar-1-gcc-O0-x86_64")
                .unwrap_err()
                .contains("is not")
        );
        assert!(
            CaseSpec::parse("scalar-x-gcc-O0-x86_64-unstripped")
                .unwrap_err()
                .contains("seed")
        );
        assert!(
            CaseSpec::parse("scalar-1-icc-O0-x86_64-unstripped")
                .unwrap_err()
                .contains("compiler")
        );
        assert!(
            CaseSpec::parse("scalar-1-gcc-O9-x86_64-unstripped")
                .unwrap_err()
                .contains("optimization")
        );
    }

    #[test]
    fn case_seeds_are_deterministic_distinct_and_31_bit() {
        assert_eq!(case_seed(42, 0), case_seed(42, 0));
        let seeds: std::collections::BTreeSet<u32> = (0..1000).map(|i| case_seed(42, i)).collect();
        assert_eq!(seeds.len(), 1000);
        assert!(seeds.iter().all(|&seed| seed <= 0x7FFF_FFFF));
        assert_ne!(case_seed(42, 0), case_seed(43, 0));
    }

    #[test]
    fn verdict_names_round_trip_and_only_equivalent_is_success() {
        for verdict in VERDICTS {
            assert_eq!(Verdict::parse(verdict.name()), Some(verdict));
        }
        assert!(Verdict::SemanticMismatch.is_behavioral_defect());
        assert!(!Verdict::RecompilationFailure.is_behavioral_defect());
        assert!(!Verdict::Unsupported.is_behavioral_defect());
    }

    #[test]
    fn the_scalar_profile_excludes_memory_features() {
        let args = Profile::Scalar.csmith_args();
        for flag in [
            "--no-argc",
            "--no-pointers",
            "--no-arrays",
            "--no-structs",
            "--no-float",
        ] {
            assert!(args.contains(&flag), "{flag}");
        }
    }
}
