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
    /// `command` when the command itself parses the flag, `global_inherited`
    /// when it is a global flag clap lets every subcommand take.
    pub scope: &'static str,
    pub reason: &'static str,
}

const GLOBAL_ACCEPTED: &str = "global flag accepted by clap but ignored by this command";
const RAW_BASE: &str = "only one-shot analysis commands map raw images with `--base`";
const RAW_ENTRY: &str = "only one-shot analysis commands seed a raw entry point with `--entry`";
const DEBUG_DB: &str = "accepted by clap but ignored by non-session `debug` subcommands";
const LOCAL_WARN: &str =
    "accepted for compatibility and emitted with a stderr warning; ignored during analysis";

const fn global(flag: &'static str, reason: &'static str) -> IgnoredFlag {
    IgnoredFlag {
        flag,
        scope: "global_inherited",
        reason,
    }
}

const fn local(flag: &'static str, reason: &'static str) -> IgnoredFlag {
    IgnoredFlag {
        flag,
        scope: "command",
        reason,
    }
}

const LIBRARY_PATH: IgnoredFlag = global(
    "--library-path",
    "only one-shot analysis commands name PE ordinal imports from library directories",
);
const BASE: IgnoredFlag = global("--base", RAW_BASE);
const ENTRY: IgnoredFlag = global("--entry", RAW_ENTRY);

/// `decomp` and `inventory` parse these and read none of them.
const DECOMP_LOCAL: &[IgnoredFlag] = &[
    local("--compiler-id", LOCAL_WARN),
    local(
        "--profile",
        "accepted for compatibility and emitted with a stderr warning; echoed only in metadata",
    ),
    local("--format", LOCAL_WARN),
    local(
        "--engine",
        "accepted for compatibility and emitted with a stderr warning; only the native engine runs",
    ),
];

/// The `inventory` subcommands take only these two; the other two exist on
/// `decomp` (and on the legacy flat parser).
const INVENTORY_LOCAL: &[IgnoredFlag] = &[DECOMP_LOCAL[0], DECOMP_LOCAL[1]];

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

/// The flags `command` ignores. `debug session` is the one nested command that
/// honors the database flags, so it has its own entry; every command not named
/// here honors all the global flags.
pub(crate) fn ignored_flags_for(command: &str) -> &'static [IgnoredFlag] {
    match command {
        "decomp" => DECOMP_LOCAL,
        "inventory" => INVENTORY_LOCAL,
        "script" | "sandbox" | "verify" | "call" | "quotient" | "evidence" | "fid" => {
            NON_ONESHOT_WITH_DB
        }
        "db" => DB,
        "debug" => DEBUG,
        "debug session" | "resources" | "schema" | "skill" | "languages" | "api" => RAW_LOAD_ONLY,
        _ => &[],
    }
}

/// The stderr line for an ignored flag.
pub(crate) fn ignored_warning(flag: &str, command: &str) -> String {
    format!("warning: `{flag}` is accepted but ignored by `{command}`")
}
