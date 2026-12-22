use cpp_demangle::DemangleOptions;
use cpp_demangle::Symbol as CppSymbol;
use msvc_demangler::demangle as msvc_demangle;
use rustc_demangle::demangle as rust_demangle;
use std::collections::HashMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const SWIFT_BATCH_SIZE: usize = 256;
const SWIFT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_SWIFT_SYMBOL_BYTES: usize = 4096;
const MAX_SWIFT_OUTPUT_BYTES: usize = 1024 * 1024;
/// The probe may hit a cold `xcrun` shim, so it gets a longer deadline than a
/// warm per-batch call.
const SWIFT_PROBE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SWIFT_PROBE_TIMEOUTS: u32 = 3;
/// Set only by a definite probe answer; never by a timeout.
static SWIFT_AVAILABLE: OnceLock<bool> = OnceLock::new();
static SWIFT_PROBE_TIMEOUTS: AtomicU32 = AtomicU32::new(0);

/// Demangles a symbol name if possible.
/// Supports Rust, C++ (Itanium/GNU), MSVC, and Swift.
pub fn demangle(name: &str) -> String {
    if is_swift_symbol(name) {
        if let Some(demangled) = swift_demangle(name) {
            return demangled;
        }
    }

    demangle_without_swift(name)
}

/// Demangle a collection while batching Swift symbols into a small number of
/// external invocations. Other demanglers remain in-process and retain the
/// same per-name behavior as `demangle`.
pub fn demangle_many(names: &[&str]) -> Vec<String> {
    let mut results: Vec<String> = names
        .iter()
        .map(|name| {
            if is_swift_symbol(name) {
                (*name).to_string()
            } else {
                demangle_without_swift(name)
            }
        })
        .collect();

    let mut unique_swift_names = Vec::new();
    let mut seen_swift_names = HashMap::new();
    for (index, name) in names.iter().enumerate() {
        if is_swift_symbol(name) && seen_swift_names.insert(*name, index).is_none() {
            unique_swift_names.push(*name);
        }
    }

    let demangled_swift_names = swift_demangle_batch(&unique_swift_names);
    let demangled_by_name: HashMap<&str, Option<String>> = unique_swift_names
        .into_iter()
        .zip(demangled_swift_names)
        .collect();
    for (index, name) in names.iter().enumerate() {
        if let Some(Some(demangled)) = demangled_by_name.get(name) {
            results[index] = demangled.clone();
        }
    }

    results
}

pub(crate) fn demangle_without_swift(name: &str) -> String {
    // 1. Rust demangling (Starts with _R or _ZN)
    if name.starts_with("_R")
        || (name.starts_with("_ZN") && (name.contains("rust") || name.contains("E")))
    {
        let demangled = rust_demangle(name).to_string();
        if demangled != name {
            return demangled;
        }
    }

    // 2. C++ (Itanium/GNU) demangling (Starts with _Z)
    if name.starts_with("_Z") {
        if let Ok(sym) = CppSymbol::new(name) {
            if let Ok(demangled) = sym.demangle(&DemangleOptions::default()) {
                return demangled;
            }
        }
    }

    // 3. MSVC demangling (Starts with ?)
    if name.starts_with('?') {
        if let Ok(demangled) = msvc_demangle(name, msvc_demangler::DemangleFlags::COMPLETE) {
            return demangled;
        }
    }

    // 4. Fallback: Check if it's Rust V0 again without checking prefix
    let demangled = rust_demangle(name).to_string();
    if demangled != name {
        return demangled;
    }

    name.to_string()
}

/// Whether `name` is mangled the way Swift mangles.
///
/// Only forms Swift alone produces count. A bare `_T` / `__T` prefix does not:
/// it begins ordinary C and C++ symbols (`_Tree_insert`, `_TIFFOpen`), and
/// every such symbol sent the loader to run the external `swift` tool.
/// What is accepted: `$s`/`$S` (Swift 4.1+, with or without Mach-O's extra
/// underscore -- ELF and COFF symbols have none),
/// `_T0` (Swift 4.0) and `_Tt[CPVOS]` (Swift 3 type names, as Objective-C
/// bridging emits them), each with Mach-O's optional extra underscore.
fn is_swift_symbol(name: &str) -> bool {
    // Reject malformed symbol names that can break argv or line correspondence.
    if name.len() > MAX_SWIFT_SYMBOL_BYTES || name.bytes().any(|b| b.is_ascii_control()) {
        return false;
    }
    // `$s`/`$S`, with or without Mach-O's extra underscore: ELF and COFF carry
    // the bare form, as do names already stripped of the underscore.
    let unprefixed = name.strip_prefix('_').unwrap_or(name);
    if let Some(mangled) = unprefixed
        .strip_prefix("$s")
        .or_else(|| unprefixed.strip_prefix("$S"))
    {
        // Something must follow: `$s` alone is not a mangled name.
        return mangled
            .bytes()
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric());
    }
    let Some(rest) = name.strip_prefix("__T").or_else(|| name.strip_prefix("_T")) else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.first() == Some(&b'0')
        || (bytes.first() == Some(&b't')
            && matches!(bytes.get(1), Some(b'C' | b'P' | b'V' | b'O' | b'S')))
}

/// Result of running the external tool. A timeout is not a statement about the
/// tool: on a loaded machine a cold `xcrun` shim can exceed any deadline.
#[derive(Debug, PartialEq, Eq)]
enum SwiftRun {
    Output(Vec<u8>),
    /// Spawn failure, non-zero exit, or output over the cap.
    Failed,
    TimedOut,
}

/// Outcome of the availability probe.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Probe {
    Available,
    Unavailable,
    TimedOut,
}

fn probe_swift(program: &str, timeout: Duration) -> Probe {
    probe_command(
        Command::new(program).args(["demangle", "--version"]),
        timeout,
    )
}

#[cfg(all(test, unix))]
fn probe_swift_with(sh_args: &[&str], timeout: Duration) -> Probe {
    probe_command(Command::new("sh").args(sh_args), timeout)
}

fn probe_command(command: &mut Command, timeout: Duration) -> Probe {
    // The tool prints its own banner (`LLVM version ...`). Left attached to
    // this process it lands on our stdout, in the middle of whatever JSON
    // the command is writing.
    match run_swift_command(command, timeout) {
        SwiftRun::Output(_) => Probe::Available,
        SwiftRun::Failed => Probe::Unavailable,
        SwiftRun::TimedOut => Probe::TimedOut,
    }
}

/// Only a definite answer is cached for the process. A timed-out probe is
/// retried (a bounded number of times), so output does not depend on whether
/// the machine happened to be busy at the first call.
fn swift_available() -> bool {
    if let Some(known) = SWIFT_AVAILABLE.get() {
        return *known;
    }
    if SWIFT_PROBE_TIMEOUTS.load(Ordering::Relaxed) >= MAX_SWIFT_PROBE_TIMEOUTS {
        return false;
    }
    record_probe(
        &SWIFT_AVAILABLE,
        &SWIFT_PROBE_TIMEOUTS,
        probe_swift("swift", SWIFT_PROBE_TIMEOUT),
    )
}

/// Cache a definite probe answer; a timeout is counted and warned about but
/// never cached.
fn record_probe(cache: &OnceLock<bool>, timeouts: &AtomicU32, probe: Probe) -> bool {
    match probe {
        Probe::Available => *cache.get_or_init(|| true),
        Probe::Unavailable => *cache.get_or_init(|| false),
        Probe::TimedOut => {
            let n = timeouts.fetch_add(1, Ordering::Relaxed) + 1;
            tracing::warn!(
                "`swift demangle --version` timed out after {:?} (attempt {n}/{MAX_SWIFT_PROBE_TIMEOUTS}); \
                 Swift symbols are left mangled for now",
                SWIFT_PROBE_TIMEOUT
            );
            false
        }
    }
}

/// Helper to demangle one Swift symbol using the system `swift` tool.
fn swift_demangle(name: &str) -> Option<String> {
    swift_demangle_batch(&[name]).into_iter().next().flatten()
}

/// Split the tool's output into one entry per input symbol. A missing or
/// extra line makes positional matching unsafe, so the whole batch is dropped.
fn parse_swift_batch_output(output: &[u8], batch: &[&str]) -> Option<Vec<Option<String>>> {
    let text = std::str::from_utf8(output).ok()?;
    let lines: Vec<_> = text.lines().collect();
    if lines.len() != batch.len() {
        return None;
    }
    Some(
        lines
            .into_iter()
            .zip(batch)
            .map(|(line, name)| {
                let demangled = line.trim();
                (!demangled.is_empty() && demangled != *name).then(|| demangled.to_string())
            })
            .collect(),
    )
}

/// Run Swift's demangler over a bounded batch so argv size stays predictable.
/// The compact mode emits one result per input symbol, preserving positional
/// correspondence for the caller. A failed batch is represented by `None`
/// entries and falls back to the original mangled symbol.
fn swift_demangle_batch(names: &[&str]) -> Vec<Option<String>> {
    if names.is_empty() || !swift_available() {
        return vec![None; names.len()];
    }

    let mut results = vec![None; names.len()];
    for (batch_index, batch) in names.chunks(SWIFT_BATCH_SIZE).enumerate() {
        let output = match run_swift_command(
            Command::new("swift")
                .args(["demangle", "--compact", "--simplified"])
                .args(batch),
            SWIFT_TIMEOUT,
        ) {
            SwiftRun::Output(output) => output,
            SwiftRun::TimedOut => {
                tracing::warn!(
                    "`swift demangle` timed out after {:?}; leaving the remaining Swift symbols mangled",
                    SWIFT_TIMEOUT
                );
                break;
            }
            // A failing tool should not cost another deadline for every
            // remaining batch in a large symbol table.
            SwiftRun::Failed => break,
        };
        let Some(parsed) = parse_swift_batch_output(&output, batch) else {
            continue;
        };
        let start = batch_index * SWIFT_BATCH_SIZE;
        for (offset, demangled) in parsed.into_iter().enumerate() {
            results[start + offset] = demangled;
        }
    }
    results
}

/// Drain stdout concurrently (a full pipe must not deadlock the child) with a
/// size and time bound. On failure kill and reap the direct child; do not join
/// a reader which could still be waiting for a descendant's inherited pipe.
fn run_swift_command(command: &mut Command, timeout: Duration) -> SwiftRun {
    let Ok(mut child) = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return SwiftRun::Failed;
    };
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return SwiftRun::Failed;
    };
    let Ok(reader) = std::thread::Builder::new().spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_SWIFT_OUTPUT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        Ok::<_, std::io::Error>(bytes)
    }) else {
        let _ = child.kill();
        let _ = child.wait();
        return SwiftRun::Failed;
    };
    let start = Instant::now();
    while start.elapsed() < timeout {
        if reader.is_finished() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let Some(bytes) = reader.join().ok().and_then(Result::ok) else {
                        return SwiftRun::Failed;
                    };
                    return if status.success() && bytes.len() <= MAX_SWIFT_OUTPUT_BYTES {
                        SwiftRun::Output(bytes)
                    } else {
                        SwiftRun::Failed
                    };
                }
                Ok(None) => {}
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return SwiftRun::Failed;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = child.wait();
    SwiftRun::TimedOut
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_swift_names_never_reach_the_tool() {
        assert!(!is_swift_symbol("$s4Test\nforged"));
        assert!(!is_swift_symbol("$s4Test\0"));
        assert!(!is_swift_symbol(&format!(
            "$s{}",
            "a".repeat(MAX_SWIFT_SYMBOL_BYTES)
        )));
    }

    #[cfg(unix)]
    #[test]
    fn external_demangler_command_has_a_deadline() {
        let start = Instant::now();
        let result = run_swift_command(
            Command::new("sh").args(["-c", "exec sleep 30"]),
            Duration::from_millis(100),
        );
        assert_eq!(result, SwiftRun::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn slow_probe_is_a_timeout_not_unavailable() {
        assert_eq!(
            probe_swift_with(&["-c", "exec sleep 30"], Duration::from_millis(100)),
            Probe::TimedOut
        );
        assert_eq!(
            probe_swift_with(&["-c", "exit 0"], Duration::from_secs(5)),
            Probe::Available
        );
        assert_eq!(
            probe_swift_with(&["-c", "exit 3"], Duration::from_secs(5)),
            Probe::Unavailable
        );
        assert_eq!(
            probe_swift("/nonexistent/fission-test-swift", Duration::from_secs(1)),
            Probe::Unavailable
        );
    }

    #[test]
    fn a_timed_out_probe_is_not_cached_as_unavailable() {
        let cache = OnceLock::new();
        let timeouts = AtomicU32::new(0);
        assert!(!record_probe(&cache, &timeouts, Probe::TimedOut));
        assert_eq!(cache.get(), None);
        assert_eq!(timeouts.load(Ordering::Relaxed), 1);
        // A later definite answer is still honoured.
        assert!(record_probe(&cache, &timeouts, Probe::Available));
        assert_eq!(cache.get(), Some(&true));

        let cache = OnceLock::new();
        assert!(!record_probe(&cache, &timeouts, Probe::Unavailable));
        assert_eq!(cache.get(), Some(&false));
    }

    #[cfg(unix)]
    #[test]
    fn output_over_the_cap_is_rejected() {
        let over = format!("head -c {} /dev/zero", MAX_SWIFT_OUTPUT_BYTES + 10);
        assert_eq!(
            run_swift_command(
                Command::new("sh").args(["-c", &over]),
                Duration::from_secs(10)
            ),
            SwiftRun::Failed
        );
        let exact = format!("head -c {} /dev/zero", MAX_SWIFT_OUTPUT_BYTES);
        assert!(matches!(
            run_swift_command(
                Command::new("sh").args(["-c", &exact]),
                Duration::from_secs(10)
            ),
            SwiftRun::Output(_)
        ));
    }

    #[test]
    fn line_count_mismatch_drops_the_whole_batch() {
        let batch = ["$s1a", "$s1b"];
        assert_eq!(parse_swift_batch_output(b"only one\n", &batch), None);
        assert_eq!(parse_swift_batch_output(b"a\nb\nextra\n", &batch), None);
        assert_eq!(
            parse_swift_batch_output(&[0xff, 0xfe, b'\n', b'x'], &batch),
            None
        );
        assert_eq!(
            parse_swift_batch_output(b"A.a\n$s1b\n", &batch),
            Some(vec![Some("A.a".to_string()), None])
        );
    }

    /// A symbol that merely starts with `_T` is C, not Swift.
    #[test]
    fn only_swift_manglings_are_swift() {
        for swift in [
            "_$s4main3fooyyF",
            "_$S4main3fooyyF",
            // The same names as an ELF or COFF symbol table carries them.
            "$s4main3fooyyF",
            "$S4main3fooyyF",
            "$sSS5countSivg",
            "_T04main3FooC",
            "__T04main3FooC",
            "_TtC4main3Foo",
            "__TtC4main3Foo",
            "_TtP4main3Bar_",
            "_TtV4main3Baz",
        ] {
            assert!(is_swift_symbol(swift), "{swift}");
        }
        for not_swift in [
            "$s",
            "_$s",
            "$",
            "$d",
            "$x.1",
            "_Tree_insert",
            "_TIFFOpen",
            "_Thread_local_x",
            "__Tp",
            "_TFoo",
            "_Tt",
            "_Ttx",
            "_Z3fooi",
            "_main",
            "main",
            "",
        ] {
            assert!(!is_swift_symbol(not_swift), "{not_swift}");
        }
    }

    #[test]
    fn test_rust_demangle() {
        let manged = "_RNvCs6id789_4core4main";
        assert_ne!(demangle(manged), manged);
    }

    #[test]
    fn test_cpp_demangle() {
        let manged = "_Z3fooi";
        assert_eq!(demangle(manged), "foo(int)");
    }

    #[test]
    fn test_msvc_demangle() {
        let manged = "?foo@@YAXH@Z";
        assert_eq!(demangle(manged), "void __cdecl foo(int)");
    }

    #[test]
    fn demangle_many_preserves_order_for_in_process_demanglers() {
        let names = ["_Z3fooi", "plain_name", "_RNvCs6id789_4core4main"];
        let demangled = demangle_many(&names);
        assert_eq!(demangled[0], "foo(int)");
        assert_eq!(demangled[1], "plain_name");
        assert_ne!(demangled[2], names[2]);
    }

    /// `swift demangle` ships with Xcode, so on macOS it is an input the
    /// platform provides; elsewhere there is nothing to run.
    #[cfg_attr(
        not(target_os = "macos"),
        ignore = "needs the `swift demangle` tool, which ships with Xcode on macOS"
    )]
    #[test]
    fn demangle_many_batches_swift_symbols_when_tool_is_available() {
        if !swift_available() {
            fission_core::test_inputs::absent("the `swift demangle` tool");
            return;
        }

        let names = ["_$s4main3fooyyF", "_$s4main3baryyF"];
        assert_eq!(
            demangle_many(&names),
            vec!["foo()".to_string(), "bar()".to_string()]
        );
    }
}

/// Undo i386 PE/COFF symbol decoration.
///
/// On 32-bit x86 Windows the compiler decorates C symbols by calling
/// convention: `_name` for cdecl, `_name@N` for stdcall, `@name@N` for
/// fastcall. DWARF, and every source-level view, records the undecorated
/// `name`. 64-bit Windows does not decorate at all, which is why this is
/// gated on the pointer width rather than applied everywhere.
///
/// Measured cost of not doing it: on the benchmark dev corpus, 186 of 726
/// ground-truth functions failed to match on the leading underscore alone,
/// taking 750 of 2708 ground-truth variables (27.7%) with them -- every
/// `gcc-m32` binary scored exactly zero because all 79 of its functions were
/// decorated.
///
/// Strips exactly one underscore, including from names that then still start
/// with one: the source name `__mingw_invalidParameterHandler` is decorated to
/// `___mingw_invalidParameterHandler`, and DWARF records the two-underscore
/// form. i386 cdecl decoration is always exactly one `_`, so removing one is
/// right regardless of what follows.
#[must_use]
pub fn undecorate_i386(name: &str) -> String {
    // Fastcall: `@name@N`.
    if let Some(rest) = name.strip_prefix('@')
        && let Some((base, suffix)) = rest.rsplit_once('@')
        && !base.is_empty()
        && suffix.chars().all(|c| c.is_ascii_digit())
        && !suffix.is_empty()
    {
        return base.to_string();
    }
    // Mangled symbols own their leading underscore: `_Z`/`_R` are Itanium and
    // Rust, and stripping it leaves a string no demangler recognizes. Those go
    // to `demangle` intact.
    if name.starts_with("_Z")
        || name.starts_with("_R")
        || name.starts_with("_$s")
        || name.starts_with("_$S")
        || name.starts_with("_T")
        || name.starts_with('?')
    {
        return name.to_string();
    }
    // Cdecl `_name`, stdcall `_name@N`. One underscore only.
    let Some(rest) = name.strip_prefix('_') else {
        return name.to_string();
    };
    if rest.is_empty() {
        return name.to_string();
    }
    match rest.rsplit_once('@') {
        Some((base, suffix))
            if !base.is_empty()
                && !suffix.is_empty()
                && suffix.chars().all(|c| c.is_ascii_digit()) =>
        {
            base.to_string()
        }
        _ => rest.to_string(),
    }
}

#[cfg(test)]
mod undecorate_tests {
    use super::undecorate_i386;

    #[test]
    fn strips_one_underscore_for_cdecl() {
        assert_eq!(undecorate_i386("_mul_ints"), "mul_ints");
        assert_eq!(undecorate_i386("_main"), "main");
    }

    /// `__mingw_invalidParameterHandler` is the source name; the object file
    /// carries `___mingw_...`. Exactly one underscore comes off, which is why
    /// this cannot bail out on a second one.
    #[test]
    fn strips_one_underscore_from_already_underscored_names() {
        assert_eq!(
            undecorate_i386("___mingw_invalidParameterHandler"),
            "__mingw_invalidParameterHandler"
        );
        assert_eq!(undecorate_i386("___dyn_tls_dtor"), "__dyn_tls_dtor");
    }

    #[test]
    fn strips_stdcall_and_fastcall_suffixes() {
        assert_eq!(undecorate_i386("_WinMain@16"), "WinMain");
        assert_eq!(undecorate_i386("@fastcall_fn@8"), "fastcall_fn");
    }

    #[test]
    fn leaves_undecorated_and_malformed_names_alone() {
        assert_eq!(undecorate_i386("main"), "main");
        assert_eq!(undecorate_i386("_"), "_");
        assert_eq!(undecorate_i386(""), "");
        // `@` with a non-numeric tail is not a stdcall suffix.
        assert_eq!(undecorate_i386("_odd@name"), "odd@name");
        // A bare `@` prefix without a numeric suffix is not fastcall.
        assert_eq!(undecorate_i386("@plain"), "@plain");
    }

    /// C++ and Rust mangling is handled by `demangle`, which keys off the
    /// leading `_Z`/`_R`. Undecorating first would leave a string no demangler
    /// recognizes, turning a readable C++ name into `ZN4core3fmtE`.
    #[test]
    fn leaves_mangled_symbols_for_the_demangler() {
        assert_eq!(undecorate_i386("_ZN4core3fmtE"), "_ZN4core3fmtE");
        assert_eq!(undecorate_i386("_RNvC4main3foo"), "_RNvC4main3foo");
        assert_eq!(undecorate_i386("?func@@YAXXZ"), "?func@@YAXXZ");
    }
}
