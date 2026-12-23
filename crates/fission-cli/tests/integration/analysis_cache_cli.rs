//! The analysis cache changes how long a command takes, not what it prints
//! (`docs/ANALYSIS_CACHE.md`).
//!
//! Every test compares three runs of one command line: with the cache off,
//! with an empty cache, and with the cache the second run filled. They have
//! to print the same bytes, and the third has to have computed nothing.
//!
//! Each test has a cache directory and a working directory of its own. The
//! working directory is empty and outside the checkout: the cache keys on a
//! listing of the resource directories found from it, and a test running
//! beside this one may write into the checkout's.
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// 21 functions: a request for all of them keeps its rows together.
fn many_functions() -> String {
    fixture("fission-dir/fixtures/ground_truth_fixture.elf")
}

fn fixture(path: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(path)
        .to_string_lossy()
        .into_owned()
}

/// Where one test keeps its cache and runs its commands.
struct Sandbox {
    dir: fission_util::tempdir::TempDir,
}

impl Sandbox {
    fn new() -> Self {
        let dir = fission_util::tempdir::tempdir().expect("temp dir");
        std::fs::create_dir(dir.path().join("cwd")).expect("working directory");
        Self { dir }
    }

    fn cache(&self) -> PathBuf {
        self.dir.path().join("cache")
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// `fission_cli` with nothing in its environment that decides whether
    /// the cache is on: `.cargo/config.toml` turns it off for every test,
    /// and so does any `FISSION_*` variable of the developer's shell or of
    /// CI. `FISSION_SLEIGH_CACHE_DIR` stays, so the compiled SLEIGH images
    /// are not built again; the cache treats it as neutral.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_fission_cli"));
        command.args(args).current_dir(self.dir.path().join("cwd"));
        for (name, _) in std::env::vars_os() {
            let is_fission = name.to_string_lossy().starts_with("FISSION_");
            if is_fission && name != "FISSION_SLEIGH_CACHE_DIR" {
                command.env_remove(&name);
            }
        }
        command.env("FISSION_ANALYSIS_CACHE_DIR", self.cache());
        command
    }

    /// Run with the cache on.
    fn cached(&self, args: &[&str]) -> Run {
        Run::of(self.command(args).output().expect("run fission_cli"))
    }

    /// Run with the cache turned off the way a measurement turns it off.
    fn uncached(&self, args: &[&str]) -> Run {
        Run::of(
            self.command(args)
                .env("FISSION_BENCHMARK_NO_CACHE", "1")
                .output()
                .expect("run fission_cli"),
        )
    }

    /// Every file in the cache directory, relative to it.
    fn cache_files(&self) -> Vec<String> {
        fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, root, out);
                } else {
                    let relative = path.strip_prefix(root).expect("below the cache");
                    out.push(relative.to_string_lossy().replace('\\', "/"));
                }
            }
        }
        let mut files = Vec::new();
        walk(&self.cache(), &self.cache(), &mut files);
        files.sort();
        files
    }

    /// The cache's files that hold `decomp` rows: `(entries, packs)`.
    fn row_files(&self) -> (usize, usize) {
        let files = self.cache_files();
        let rows = files.iter().filter(|file| file.starts_with("decomp-rows/"));
        let packs = rows.clone().filter(|file| file.ends_with(".fap")).count();
        let entries = rows.filter(|file| file.ends_with(".fac")).count();
        (entries, packs)
    }
}

struct Run {
    stdout: Vec<u8>,
    stderr: String,
    success: bool,
}

impl Run {
    fn of(output: Output) -> Self {
        Self {
            stdout: output.stdout,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            success: output.status.success(),
        }
    }

    fn ok(self) -> Self {
        assert!(self.success, "command failed: {}", self.stderr);
        self
    }

    /// What follows `prefix` on the `--verbose` line that starts with it,
    /// taking the last such line.
    fn verbose(&self, prefix: &str) -> Option<&str> {
        self.stderr
            .lines()
            .filter_map(|line| line.strip_prefix(prefix))
            .next_back()
    }

    /// `(kept, asked for)` of `decomp --verbose`.
    fn rows_kept(&self) -> (usize, usize) {
        let line = self
            .verbose("[*] Rows kept from an earlier run: ")
            .unwrap_or_else(|| panic!("no row line in: {}", self.stderr));
        let (kept, of) = line.split_once(" of ").expect("N of M");
        (kept.parse().expect("kept"), of.parse().expect("asked for"))
    }

    /// `(reused, computed, stored)` of the `--verbose` summary.
    fn counters(&self) -> (u64, u64, u64) {
        let line = self
            .verbose("[*] Analysis cache: ")
            .unwrap_or_else(|| panic!("no cache line in: {}", self.stderr));
        let numbers: Vec<u64> = line
            .split(", ")
            .map(|part| {
                let number = part.split(' ').next().expect("a number");
                number
                    .parse()
                    .unwrap_or_else(|_| panic!("not a summary: {line}"))
            })
            .collect();
        assert_eq!(numbers.len(), 3, "{line}");
        (numbers[0], numbers[1], numbers[2])
    }

    /// Whether `--verbose` said the cache was on.
    fn cache_was_on(&self) -> bool {
        self.stderr
            .lines()
            .any(|line| line.starts_with("[*] Analysis cache: on ("))
    }

    fn rows(&self) -> Vec<Value> {
        serde_json::from_slice(&self.stdout).expect("a JSON array of rows")
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Run `args` with the cache off, cold and warm, and hold the three to the
/// same output. Returns the cold and the warm run.
fn same_output_cold_and_warm(sandbox: &Sandbox, args: &[&str]) -> (Run, Run) {
    let reference = sandbox.uncached(args).ok();
    assert!(!reference.cache_was_on(), "{}", reference.stderr);
    let cold = sandbox.cached(args).ok();
    assert!(cold.cache_was_on(), "the cache is off: {}", cold.stderr);
    let warm = sandbox.cached(args).ok();
    assert!(!reference.stdout.is_empty(), "the command prints something");
    assert_eq!(
        text(&cold.stdout),
        text(&reference.stdout),
        "{args:?}: cold"
    );
    assert_eq!(
        text(&warm.stdout),
        text(&reference.stdout),
        "{args:?}: warm"
    );
    (cold, warm)
}

/// Whatever cargo runs in this workspace runs with the cache off
/// (`.cargo/config.toml`), so a test that spawns `fission_cli` without a
/// thought for the cache neither reads nor writes the developer's.
#[test]
fn tests_run_with_the_cache_turned_off() {
    let value = std::env::var("FISSION_BENCHMARK_NO_CACHE").unwrap_or_default();
    assert!(
        !value.is_empty() && value != "0",
        "FISSION_BENCHMARK_NO_CACHE is {value:?}: `.cargo/config.toml` sets it for tests"
    );
}

#[test]
fn a_repeated_batch_prints_the_rows_it_printed_without_rendering_them() {
    let fixture = many_functions();
    for form in [&["--json", "--no-stats"][..], &[][..]] {
        let sandbox = Sandbox::new();
        let mut args = vec!["--no-db", "decomp", &fixture, "--all", "--verbose"];
        args.extend_from_slice(form);
        let (cold, warm) = same_output_cold_and_warm(&sandbox, &args);

        let (kept, asked) = cold.rows_kept();
        assert_eq!(kept, 0, "{form:?}");
        assert!(asked >= 16, "the fixture has enough functions: {asked}");
        assert_eq!(warm.rows_kept(), (asked, asked), "{form:?}");
        let (_, computed, stored) = warm.counters();
        assert_eq!((computed, stored), (0, 0), "{form:?}: {}", warm.stderr);
        // The rows of a request this size are in one file.
        assert_eq!(sandbox.row_files(), (0, 1), "{:?}", sandbox.cache_files());
        // The run that added to the cache bounded it: the scan left its mark.
        assert!(
            sandbox.cache_files().contains(&".maintained".to_string()),
            "{:?}",
            sandbox.cache_files()
        );
    }
}

#[test]
fn a_repeated_single_function_prints_the_row_it_printed() {
    let fixture = many_functions();
    let sandbox = Sandbox::new();
    let all = sandbox
        .uncached(&[
            "--no-db",
            "decomp",
            &fixture,
            "--all",
            "--json",
            "--no-stats",
        ])
        .ok()
        .rows();
    let address = all[all.len() / 2]["address"]
        .as_str()
        .expect("address")
        .to_string();

    for form in [&["--json"][..], &["--json", "--no-stats"][..], &[][..]] {
        let mut args = vec![
            "--no-db",
            "decomp",
            &fixture,
            "--addr",
            &address,
            "--verbose",
        ];
        args.extend_from_slice(form);
        if form == ["--json"] {
            // Rows with build statistics carry durations, which no two
            // renders share: the warm run has to print the cold run's row.
            let cold = sandbox.cached(&args).ok();
            let warm = sandbox.cached(&args).ok();
            assert_eq!(text(&warm.stdout), text(&cold.stdout));
            assert_eq!(warm.rows_kept(), (1, 1));
        } else {
            let (cold, warm) = same_output_cold_and_warm(&sandbox, &args);
            assert_eq!(cold.rows_kept(), (0, 1), "{form:?}");
            assert_eq!(warm.rows_kept(), (1, 1), "{form:?}");
            assert_eq!(warm.counters().1, 0, "{form:?}: {}", warm.stderr);
        }
    }
    // One row per form, each in an entry of its own.
    assert_eq!(sandbox.row_files(), (3, 0), "{:?}", sandbox.cache_files());
}

/// A function asked for at an address inside it is not the row of the
/// function asked for at its entry: the row names the address it answers.
#[test]
fn an_address_inside_a_function_is_a_row_of_its_own() {
    let fixture = many_functions();
    let sandbox = Sandbox::new();
    let rows = sandbox
        .uncached(&[
            "--no-db",
            "decomp",
            &fixture,
            "--all",
            "--json",
            "--no-stats",
        ])
        .ok()
        .rows();
    let (entry, inside) = rows
        .iter()
        .find_map(|row| {
            let address = row["address"].as_str()?.trim_start_matches("0x");
            let entry = u64::from_str_radix(address, 16).ok()?;
            (row["size"].as_u64()? > 4)
                .then(|| (format!("0x{entry:x}"), format!("0x{:x}", entry + 4)))
        })
        .expect("a function longer than four bytes");
    let at = |address: &str| -> Vec<String> {
        [
            "--no-db",
            "decomp",
            &fixture,
            "--addr",
            address,
            "--json",
            "--no-stats",
            "--verbose",
        ]
        .map(str::to_string)
        .to_vec()
    };
    let run = |address: &str| {
        let args = at(address);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        same_output_cold_and_warm(&sandbox, &args)
    };

    let (cold, warm) = run(&inside);
    assert_eq!(cold.rows_kept(), (0, 1));
    assert_eq!(warm.rows_kept(), (1, 1));
    let row = &warm.rows()[0];
    assert_eq!(row["address"], inside.as_str());
    assert_eq!(row["canonical_address"], entry.as_str());

    // The entry is another question: it is rendered, and its row does not
    // name the inner address.
    let (cold, warm) = run(&entry);
    assert_eq!(cold.rows_kept(), (0, 1));
    assert_eq!(warm.rows_kept(), (1, 1));
    let row = &warm.rows()[0];
    assert_eq!(row["address"], entry.as_str());
    assert!(row.get("canonical_address").is_none(), "{row}");

    // The inner address still answers as before.
    let (_, again) = run(&inside);
    assert_eq!(again.rows()[0]["address"], inside.as_str());
}

#[test]
fn a_request_reuses_the_rows_another_request_rendered() {
    let fixture = many_functions();
    let sandbox = Sandbox::new();
    let reference = sandbox
        .uncached(&[
            "--no-db",
            "decomp",
            &fixture,
            "--all",
            "--json",
            "--no-stats",
        ])
        .ok();
    let rows = reference.rows();
    let picked: Vec<&str> = [1, rows.len() - 2]
        .into_iter()
        .map(|index| rows[index]["address"].as_str().expect("address"))
        .collect();
    let list = sandbox.path("addresses.txt");
    std::fs::write(&list, format!("{}\n{}\n", picked[0], picked[1])).expect("write addresses");
    let list = list.to_string_lossy().into_owned();
    let subset = [
        "--no-db",
        "decomp",
        &fixture,
        "--addresses-file",
        &list,
        "--json",
        "--no-stats",
        "--verbose",
    ];
    let all = [
        "--no-db",
        "decomp",
        &fixture,
        "--all",
        "--json",
        "--no-stats",
        "--verbose",
    ];
    let subset_reference = sandbox.uncached(&subset).ok();

    // Two functions first: their rows are entries of their own.
    let first = sandbox.cached(&subset).ok();
    assert_eq!(first.rows_kept(), (0, 2));
    assert_eq!(text(&first.stdout), text(&subset_reference.stdout));
    assert_eq!(sandbox.row_files(), (2, 0));

    // Every function next: two rows are reused, the rest rendered, and the
    // two join the others in the one file.
    let whole = sandbox.cached(&all).ok();
    assert_eq!(whole.rows_kept(), (2, rows.len()));
    assert_eq!(text(&whole.stdout), text(&reference.stdout));
    assert_eq!(sandbox.row_files(), (0, 1), "{:?}", sandbox.cache_files());

    // And the two again, now from that file.
    let again = sandbox.cached(&subset).ok();
    assert_eq!(again.rows_kept(), (2, 2));
    assert_eq!(text(&again.stdout), text(&subset_reference.stdout));
    let whole_again = sandbox.cached(&all).ok();
    assert_eq!(whole_again.rows_kept(), (rows.len(), rows.len()));
    assert_eq!(text(&whole_again.stdout), text(&reference.stdout));

    // A row asked for alone is another question (the facts the batch shares
    // are not built for one function) and is rendered.
    let alone = sandbox
        .cached(&[
            "--no-db",
            "decomp",
            &fixture,
            "--addr",
            picked[0],
            "--json",
            "--no-stats",
            "--verbose",
        ])
        .ok();
    assert_eq!(alone.rows_kept(), (0, 1));
}

/// A batch prints its rows by address, whatever order the request names
/// them in. Kept rows and rendered ones are put back into that one order, so
/// a request that is partly answered prints what an uncached run prints.
#[test]
fn kept_and_rendered_rows_print_in_the_order_an_uncached_run_prints_them() {
    let fixture = many_functions();
    let sandbox = Sandbox::new();
    let reference = sandbox
        .uncached(&[
            "--no-db",
            "decomp",
            &fixture,
            "--all",
            "--json",
            "--no-stats",
        ])
        .ok();
    let rows = reference.rows();
    assert!(rows.len() > 9, "the fixture has {} functions", rows.len());
    let address = |index: usize| rows[index]["address"].as_str().expect("address");
    // Each list names its functions from the highest address down: the
    // reverse of the order they are printed in.
    let list = |name: &str, picked: &[usize]| -> String {
        let lines: String = picked
            .iter()
            .map(|&index| format!("{}\n", address(index)))
            .collect();
        let path = sandbox.path(name);
        std::fs::write(&path, lines).expect("write addresses");
        path.to_string_lossy().into_owned()
    };
    let some = list("some.txt", &[9, 5, 1]);
    let more = list("more.txt", &[9, 7, 5, 3, 1]);
    let request = |list: &str| -> Vec<String> {
        [
            "--no-db",
            "decomp",
            &fixture,
            "--addresses-file",
            list,
            "--json",
            "--no-stats",
            "--verbose",
        ]
        .map(str::to_string)
        .to_vec()
    };
    let run = |list: &str, cached: bool| -> Run {
        let args = request(list);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        if cached {
            sandbox.cached(&args).ok()
        } else {
            sandbox.uncached(&args).ok()
        }
    };

    let more_reference = run(&more, false);
    let printed: Vec<Value> = more_reference
        .rows()
        .iter()
        .map(|row| row["address"].clone())
        .collect();
    assert_eq!(
        printed,
        [1, 3, 5, 7, 9].map(|index| Value::from(address(index))),
        "rows are printed by address"
    );

    // Three of the five are rendered and kept first.
    assert_eq!(run(&some, true).rows_kept(), (0, 3));
    // The five next: three kept rows and two rendered ones, interleaved.
    let mixed = run(&more, true);
    assert_eq!(mixed.rows_kept(), (3, 5));
    assert_eq!(text(&mixed.stdout), text(&more_reference.stdout));
    // And again, with every row kept.
    let kept = run(&more, true);
    assert_eq!(kept.rows_kept(), (5, 5));
    assert_eq!(text(&kept.stdout), text(&more_reference.stdout));
}

#[test]
fn the_number_of_workers_is_no_part_of_a_row() {
    let fixture = many_functions();
    let sandbox = Sandbox::new();
    let args = [
        "--no-db",
        "decomp",
        &fixture,
        "--all",
        "--json",
        "--no-stats",
        "--verbose",
    ];
    let cold = Run::of(
        sandbox
            .command(&args)
            .env("FISSION_RUST_DECOMP_WORKERS", "1")
            .output()
            .expect("run fission_cli"),
    )
    .ok();
    assert!(cold.cache_was_on(), "{}", cold.stderr);
    let warm = Run::of(
        sandbox
            .command(&args)
            .env("FISSION_RUST_DECOMP_WORKERS", "3")
            .output()
            .expect("run fission_cli"),
    )
    .ok();
    let (kept, asked) = warm.rows_kept();
    assert_eq!(kept, asked);
    assert_eq!(text(&warm.stdout), text(&cold.stdout));
    let jobs = sandbox
        .cached(&[
            "--no-db",
            "decomp",
            &fixture,
            "--all",
            "--json",
            "--no-stats",
            "--verbose",
            "--jobs",
            "2",
            "--timeout-ms",
            "60000",
        ])
        .ok();
    assert_eq!(jobs.rows_kept(), (asked, asked));
    assert_eq!(text(&jobs.stdout), text(&cold.stdout));
}

#[test]
fn a_changed_program_is_analysed_again() {
    let sandbox = Sandbox::new();
    let program = sandbox.path("program.elf");
    let original = std::fs::read(many_functions()).expect("read fixture");
    std::fs::write(&program, &original).expect("copy fixture");
    let path = program.to_string_lossy().into_owned();
    let args = [
        "--no-db",
        "decomp",
        &path,
        "--all",
        "--json",
        "--no-stats",
        "--verbose",
    ];
    let cold = sandbox.cached(&args).ok();
    let (_, asked) = cold.rows_kept();
    assert_eq!(sandbox.cached(&args).ok().rows_kept(), (asked, asked));

    // The same path, other bytes: the first function's first instruction
    // byte, found through the row that names its address.
    let rows = cold.rows();
    let address = rows[0]["address"].as_str().expect("address");
    let address = u64::from_str_radix(address.trim_start_matches("0x"), 16).expect("hex");
    let mut changed = original.clone();
    let offset = elf64_file_offset(&original, address).expect("the function is in the file");
    // `ret`: the function now does something else, whatever it did.
    changed[offset] = 0xc3;
    assert_ne!(changed, original);
    std::fs::write(&program, &changed).expect("write the changed program");

    let after = sandbox.cached(&args).ok();
    assert_eq!(after.rows_kept().0, 0, "{}", after.stderr);
    let reference = sandbox.uncached(&args).ok();
    assert_eq!(text(&after.stdout), text(&reference.stdout));
    assert_ne!(
        text(&after.stdout),
        text(&cold.stdout),
        "the change shows in the output"
    );

    // The original bytes back at the same path are the first program again.
    std::fs::write(&program, &original).expect("restore the program");
    let restored = sandbox.cached(&args).ok();
    assert_eq!(restored.rows_kept(), (asked, asked));
    assert_eq!(text(&restored.stdout), text(&cold.stdout));
}

/// The user's renames beside a binary are part of what its rows say: rows
/// kept before they changed are not the answer afterwards.
#[test]
fn an_edited_sidecar_is_not_answered_with_rows_kept_before_it() {
    let sandbox = Sandbox::new();
    let program = sandbox.path("program.elf");
    // `_start_c` calls `bench`, which nothing outside the file can name, so a
    // name of the user's takes its place at the call.
    let original = fixture("fission-emulator/fixtures/bench/collatz.x64.elf");
    std::fs::copy(original, &program).expect("copy fixture");
    let path = program.to_string_lossy().into_owned();
    let args = [
        "--no-db",
        "decomp",
        &path,
        "--all",
        "--json",
        "--no-stats",
        "--verbose",
    ];
    let cold = sandbox.cached(&args).ok();
    let (_, asked) = cold.rows_kept();
    assert_eq!(sandbox.cached(&args).ok().rows_kept(), (asked, asked));

    let rows = cold.rows();
    let address = rows
        .iter()
        .find(|row| row["name"] == "bench")
        .and_then(|row| row["address"].as_str())
        .expect("a row for `bench`");
    let sidecar = sandbox.path("program.fission.json");
    std::fs::write(
        &sidecar,
        format!(r#"{{"user_function_names":{{"{address}":"renamed_by_user"}}}}"#),
    )
    .expect("write the sidecar");

    let after = sandbox.cached(&args).ok();
    let reference = sandbox.uncached(&args).ok();
    assert_ne!(
        text(&reference.stdout),
        text(&cold.stdout),
        "the rename shows in the output"
    );
    assert_eq!(text(&after.stdout), text(&reference.stdout));
    assert_eq!(after.rows_kept().0, 0, "{}", after.stderr);

    // Without the sidecar the rows kept first answer again.
    std::fs::remove_file(&sidecar).expect("remove the sidecar");
    let restored = sandbox.cached(&args).ok();
    assert_eq!(restored.rows_kept(), (asked, asked));
    assert_eq!(text(&restored.stdout), text(&cold.stdout));
}

/// The file offset of virtual address `address` in a little-endian ELF64
/// image, through its program headers.
fn elf64_file_offset(image: &[u8], address: u64) -> Option<usize> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(image.get(at..at + 2)?.try_into().ok()?));
    let u64_at = |at: usize| Some(u64::from_le_bytes(image.get(at..at + 8)?.try_into().ok()?));
    let table = usize::try_from(u64_at(0x20)?).ok()?;
    let entry_size = usize::from(u16_at(0x36)?);
    let count = usize::from(u16_at(0x38)?);
    (0..count).find_map(|index| {
        let header = table + index * entry_size;
        let offset = u64_at(header + 0x08)?;
        let start = u64_at(header + 0x10)?;
        let file_size = u64_at(header + 0x20)?;
        (address >= start && address < start + file_size)
            .then(|| usize::try_from(offset + (address - start)).ok())?
    })
}

#[test]
fn xrefs_and_callgraph_print_what_they_printed() {
    let fixture = many_functions();
    let sandbox = Sandbox::new();
    let rows = sandbox
        .uncached(&[
            "--no-db",
            "decomp",
            &fixture,
            "--all",
            "--json",
            "--no-stats",
        ])
        .ok()
        .rows();
    let address = rows[0]["address"].as_str().expect("address").to_string();
    let commands: [&[&str]; 6] = [
        &["xrefs", &fixture, "--json"],
        &["xrefs", &fixture],
        &["xrefs", &fixture, "--to", &address],
        &["xrefs", &fixture, "--function", &address, "--json"],
        &["callgraph", &fixture, "--json"],
        &["callgraph", &fixture],
    ];
    for command in commands {
        let mut args = vec!["--no-db"];
        args.extend_from_slice(command);
        args.push("--verbose");
        let (cold, warm) = same_output_cold_and_warm(&sandbox, &args);
        assert!(cold.counters().2 > 0, "{command:?}: {}", cold.stderr);
        let (reused, computed, stored) = warm.counters();
        assert!(reused > 0, "{command:?}: {}", warm.stderr);
        assert_eq!((computed, stored), (0, 0), "{command:?}: {}", warm.stderr);
    }
    let outputs = sandbox
        .cache_files()
        .iter()
        .filter(|file| file.starts_with("command-output/"))
        .count();
    assert_eq!(outputs, commands.len(), "{:?}", sandbox.cache_files());

    // A command that fails is not kept: it fails again.
    let missing = [
        "--no-db",
        "callgraph",
        &fixture,
        "--function",
        "0x1",
        "--verbose",
    ];
    for _ in 0..2 {
        let run = sandbox.cached(&missing);
        assert!(!run.success);
        assert!(run.stdout.is_empty());
        assert!(run.stderr.contains("no discovered function starts at 0x1"));
    }
}

#[test]
fn a_measurement_or_an_override_reads_and_writes_nothing() {
    let fixture = many_functions();
    let resources = Sandbox::new();
    let resource_root = resources.path("bundle");
    std::fs::create_dir(&resource_root).expect("bundle directory");
    let resource_root = resource_root.to_string_lossy().into_owned();
    let decomp = ["decomp", &fixture, "--all", "--json", "--verbose"];

    struct Case<'a> {
        what: &'a str,
        before: &'a [&'a str],
        after: &'a [&'a str],
        env: Option<(&'a str, &'a str)>,
        reason: &'a str,
    }
    let cases = [
        Case {
            what: "the measurement switch",
            before: &["--no-db"],
            after: &[],
            env: Some(("FISSION_BENCHMARK_NO_CACHE", "1")),
            reason: "FISSION_BENCHMARK_NO_CACHE is set",
        },
        Case {
            what: "--benchmark",
            before: &["--no-db"],
            after: &["--benchmark"],
            env: None,
            reason: "--benchmark is in effect",
        },
        Case {
            what: "a FISSION_ variable the cache does not know",
            before: &["--no-db"],
            after: &[],
            env: Some(("FISSION_SOME_FUTURE_SWITCH", "1")),
            reason: "FISSION_SOME_FUTURE_SWITCH is set",
        },
        Case {
            what: "--resource-root",
            before: &["--no-db", "--resource-root", &resource_root],
            after: &[],
            env: None,
            reason: "--resource-root is in effect",
        },
    ];
    for case in cases {
        let sandbox = Sandbox::new();
        let mut args: Vec<&str> = case.before.to_vec();
        args.extend_from_slice(&decomp);
        args.extend_from_slice(case.after);
        for _ in 0..2 {
            let mut command = sandbox.command(&args);
            if let Some((name, value)) = case.env {
                command.env(name, value);
            }
            let run = Run::of(command.output().expect("run fission_cli")).ok();
            assert_eq!(
                run.verbose("[*] Analysis cache: "),
                Some(format!("off ({})", case.reason).as_str()),
                "{}: {}",
                case.what,
                run.stderr
            );
            assert!(
                run.verbose("[*] Rows kept from an earlier run: ").is_none(),
                "{}",
                case.what
            );
            assert_eq!(sandbox.cache_files(), Vec::<String>::new(), "{}", case.what);
        }
    }

    // The value `0` and the empty value leave the cache on.
    for value in ["0", ""] {
        let sandbox = Sandbox::new();
        let mut args = vec!["--no-db"];
        args.extend_from_slice(&decomp);
        let run = Run::of(
            sandbox
                .command(&args)
                .env("FISSION_BENCHMARK_NO_CACHE", value)
                .output()
                .expect("run fission_cli"),
        )
        .ok();
        assert!(run.cache_was_on(), "{value:?}: {}", run.stderr);
        assert!(!sandbox.cache_files().is_empty(), "{value:?}");
    }
}

#[test]
fn a_command_that_analyses_no_program_leaves_no_cache_behind() {
    let sandbox = Sandbox::new();
    let run = sandbox.cached(&["resources", "status", "--json"]);
    assert!(!run.stdout.is_empty(), "{}", run.stderr);
    assert_eq!(sandbox.cache_files(), Vec::<String>::new());
}

#[test]
fn a_damaged_cache_is_computed_again() {
    let fixture = many_functions();
    let sandbox = Sandbox::new();
    let args = [
        "--no-db",
        "decomp",
        &fixture,
        "--all",
        "--json",
        "--no-stats",
        "--verbose",
    ];
    let cold = sandbox.cached(&args).ok();
    let (_, asked) = cold.rows_kept();

    // Every file of the cache cut in half: nothing in it is whole.
    let files = sandbox.cache_files();
    assert!(files.len() >= 4, "{files:?}");
    for file in &files {
        let path = sandbox.cache().join(file);
        let bytes = std::fs::read(&path).expect("read cache file");
        std::fs::write(&path, &bytes[..bytes.len() / 2]).expect("cut cache file");
    }
    let after = sandbox.cached(&args).ok();
    assert_eq!(text(&after.stdout), text(&cold.stdout));
    // The pack file is cut in the middle of a record: the rows in front of
    // the cut are still whole, the rest are rendered.
    let (kept, of) = after.rows_kept();
    assert_eq!(of, asked);
    assert!(kept < asked, "{kept} of {asked}");

    // And the run after that finds everything again.
    let warm = sandbox.cached(&args).ok();
    assert_eq!(warm.rows_kept(), (asked, asked));
    assert_eq!(text(&warm.stdout), text(&cold.stdout));
}
