//! The one table of flags a command accepts but cannot honor.
//!
//! Two readers share it: the runtime warnings printed by the parser
//! (`ignored_flag_warnings` in `args/mod.rs`) and the `ignored_flags` /
//! `ignored_or_compatibility_flags` sections of `schema --capabilities`. A flag
//! is added here once, and both surfaces change together.

/// A flag the command line accepts and the command does not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IgnoredFlag {
    pub flag: &'static str,
    /// `global_inherited`: a global flag clap lets every subcommand take. (No
    /// command parses a flag of its own that it then ignores.)
    pub scope: &'static str,
    pub reason: &'static str,
}

const GLOBAL_ACCEPTED: &str = "global flag accepted by clap but ignored by this command";
const RAW_BASE: &str = "only the one-shot analysis commands, `verify`, `call` and `sandbox` map raw images with `--base`";
const RAW_ENTRY: &str = "only the one-shot analysis commands, `verify`, `call` and `sandbox` seed a raw entry point with `--entry`";
const DEBUG_DB: &str = "accepted by clap but ignored by non-session `debug` subcommands";

const fn global(flag: &'static str, reason: &'static str) -> IgnoredFlag {
    IgnoredFlag {
        flag,
        scope: "global_inherited",
        reason,
    }
}

const LIBRARY_PATH: IgnoredFlag = global(
    "--library-path",
    "only the one-shot analysis commands, `verify`, `call` and `sandbox` name PE ordinal imports from library directories",
);
const BASE: IgnoredFlag = global("--base", RAW_BASE);
const ENTRY: IgnoredFlag = global("--entry", RAW_ENTRY);

/// Commands that load the binary their own way but may honor the database.
const NON_ONESHOT_WITH_DB: &[IgnoredFlag] = &[
    global("--language", GLOBAL_ACCEPTED),
    global("--arch", GLOBAL_ACCEPTED),
    global("--member", GLOBAL_ACCEPTED),
    global("--db", GLOBAL_ACCEPTED),
    global("--no-db", GLOBAL_ACCEPTED),
    LIBRARY_PATH,
    BASE,
    ENTRY,
];

/// `call` and `sandbox` load the program through `oneshot::load` (so they honor
/// every flag that decides which program that is) but apply no analysis
/// database: what they run is the image, not the decisions made about it.
const LOADS_WITHOUT_DB: &[IgnoredFlag] = &[
    global("--db", GLOBAL_ACCEPTED),
    global("--no-db", GLOBAL_ACCEPTED),
];

const ONE_PROGRAM: &str = "describes one program; `decomp-dir` loads every program in a folder";

/// `decomp-dir` honors the flags that can apply to every file it loads.
const DECOMP_DIR: &[IgnoredFlag] = &[
    global("--language", ONE_PROGRAM),
    global("--arch", ONE_PROGRAM),
    global("--member", ONE_PROGRAM),
    global("--db", ONE_PROGRAM),
    global("--base", ONE_PROGRAM),
    global("--entry", ONE_PROGRAM),
];

/// `db` is the one command that reads `--db`.
const DB: &[IgnoredFlag] = &[
    global("--language", GLOBAL_ACCEPTED),
    global("--arch", GLOBAL_ACCEPTED),
    global("--member", GLOBAL_ACCEPTED),
    global("--no-db", GLOBAL_ACCEPTED),
    LIBRARY_PATH,
    BASE,
    ENTRY,
];

const DEBUG: &[IgnoredFlag] = &[
    global("--db", DEBUG_DB),
    global("--no-db", DEBUG_DB),
    LIBRARY_PATH,
    BASE,
    ENTRY,
];

const RAW_LOAD_ONLY: &[IgnoredFlag] = &[LIBRARY_PATH, BASE, ENTRY];

const NO_PROGRAM: &str = "reads a model file and loads no program";

/// `model` loads no program, so no flag that says which one, or how, applies.
const MODEL: &[IgnoredFlag] = &[
    global("--language", NO_PROGRAM),
    global("--arch", NO_PROGRAM),
    global("--member", NO_PROGRAM),
    global("--db", NO_PROGRAM),
    global("--no-db", NO_PROGRAM),
    global("--library-path", NO_PROGRAM),
    global("--base", NO_PROGRAM),
    global("--entry", NO_PROGRAM),
];

/// The flags `command` ignores. `debug session` is the one nested command that
/// honors the database flags, so it has its own entry; every command not named
/// here honors all the global flags.
pub(crate) fn ignored_flags_for(command: &str) -> &'static [IgnoredFlag] {
    match command {
        "script" | "evidence" => NON_ONESHOT_WITH_DB,
        "sandbox" | "call" => LOADS_WITHOUT_DB,
        // Loads through `oneshot::load` and applies the database as `decomp` does.
        "verify" => &[],
        "db" => DB,
        "model" => MODEL,
        "decomp-dir" => DECOMP_DIR,
        "debug" => DEBUG,
        "debug session" | "resources" | "schema" | "skill" | "runtime" | "languages" | "api"
        | "compile" => RAW_LOAD_ONLY,
        _ => &[],
    }
}

/// The stderr line for an ignored flag.
pub(crate) fn ignored_warning(flag: &str, command: &str) -> String {
    format!("warning: `{flag}` is accepted but ignored by `{command}`")
}
