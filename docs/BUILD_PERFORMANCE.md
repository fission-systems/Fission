# Build time and build disk: what was measured, what was kept

Measured 2026-12-02/03 on main `487a3225a`, rustc/cargo 1.100.0, on
GitHub-hosted runners (`ubuntu-24.04`: 4 vCPU, `macos-15`: 3 CPU) with no
cache of any kind, `CARGO_INCREMENTAL=0` as in CI. The workflows that did the
measuring lived only on `remote/build-timing*` and `remote/profile-identity*`
branches and were never merged; their runs are linked per table.

## How it was measured, and why that way

A first pass ran one variant per runner (run
[46982100461](https://github.com/fission-systems/Fission/actions/runs/46982100461)).
Its numbers are not usable for time: `debug = 0`, which can only do less work
than `debug = 1`, cost 15% *more* CPU than the base on another runner. Hosted
runners differ in hardware by more than most of the effects measured here.

So every time comparison below comes from one runner building the base and the
variant alternately, **A B A B**, from an empty `target/` each time (run
[46987909124](https://github.com/fission-systems/Fission/actions/runs/46987909124)).
The two repeats of a side agree within about 2% except where noted. Disk
sizes (`du -sk target`) do not depend on the runner and agree in both runs.

Per side and repeat:

- **clean**: `cargo nextest run --workspace --locked --no-run`, the build of
  the CI test lane, from nothing (dependencies already fetched).
- **touch `fission-pcode-ir`**: touch a low crate most of the workspace
  depends on, rebuild. Everything above it recompiles and every test binary
  relinks.
- **touch `fission-emulator`**: the same for the crate that had 60 test files.
- **edit an emulator test file**: append a comment to one integration test
  file, rebuild.

CPU is user + system time of the build's process tree. The CI test build is
bound by total CPU, not by a chain of crates: `cargo --timings` shows an
average concurrency of 3.98 on the 4-vCPU runner. A crate split that
shortens the critical path (for example `fission-pcode`, the largest unit at
150 s for its unit tests) cannot help CI there, so none was made.

## Results

### 1. One integration-test binary per crate — kept

Every `tests/*.rs` file is a test binary of its own, linked against the whole
dependency graph. The ten crates with the most (`fission-emulator` 60,
`fission-cli` 36, `fission-solver` 18, `fission-dir` 14, `fission-loader` 11,
`fission-dynamic` 8, `fission-static` 5, `fission-analysis-db` 4,
`fission-evidence` 3, `fission-sleigh` 3) now keep them as modules of
`tests/integration/main.rs`. Test binaries in the workspace (including each
crate's unit-test binary): **215 → 73**.

Linux, `ubuntu-24.04`, mean of two A B pairs:

| Build | Base | One binary per crate | Change |
|---|---|---|---|
| clean, wall | 387 s | 358 s | −7.4% |
| clean, CPU | 1,481 s | 1,392 s | −6.0% |
| `target/` after clean | 21.5 GiB | 10.5 GiB | **−51%** |
| touch `fission-pcode-ir`, wall | 213 s | 179 s | −15.9% |
| touch `fission-emulator`, wall | 112 s | 81 s | −27.7% |
| edit one emulator test file, wall | 3.7 / 6.9 s | 5.8 s | about the same |
| edit one emulator test file, CPU | 2.9 s | 17.1 s | +14 s |

macOS, `macos-15`: `target/` −28%, times within the runner's noise, and
+10 s to rebuild after editing one test file (section 6).

The cost is the last row: editing one test file now recompiles all of its
crate's integration tests (58 modules for the emulator) instead of one file.
On the developer machine incremental compilation is on, which shrinks this;
in CI every build is a clean or touch build, which is where the gains are.

In CI the test job's sccache is nearly all hits on the cacheable part (main
push run 46991726229: 30 cacheable requests, 96.67% hits) and **148 of 178
compile requests are not cacheable**: those are the test binaries and their
links. That is the part this change shrinks.

What did not move into the shared binary, and why:

- run by name in CI or docs (`--test`): `native_differential`,
  fission-cli's `compatibility` (formerly `debug_session_cli`), `differential`
  (fission-solver, formerly `differential_z3`), `corpus_dev_sweep`, and
  fission-debug-native's `compatibility` (in fission-dynamic until ADR 0041;
  formerly `linux_debug_launch`, `macos_live` and `windows_live`, one module
  per host);
- installs a global allocator or a panic hook, which would apply to every
  test in the binary: fission-dynamic's `invariants` (formerly
  `forensic_provenance_memory`), the loader's three
  `*_malformed_headers` sweeps (now one binary, `boundary`, with
  `boundary/mutation.rs`);
- sets a process-wide environment variable it documents no other test reads:
  `linux_guest_abi` (`FISSION_LIB_PATH`).

(ADR 0029 later moved `corpus_dev_sweep` into `fission-emulator`'s
`integration` binary, run as `--test integration -- corpus_dev_sweep::
--ignored`, and renamed `linux_guest_abi` to `compatibility`, still a binary of
its own for the same reason.)

`fission-plugin` (4 files) was left alone: its security tests set
host-secret environment variables for worker processes. (The crate was
removed on 2026-12-08; its event-bus tests moved to
`crates/fission-dynamic/tests/integration/event_bus.rs`.)

Test names change from `<binary> <test>` to `integration <file>::<test>`.
nextest still runs every test in a process of its own, so the change in
isolation is only for `cargo test` users, who now share a process across what
were separate files. Each `main.rs` has `every_file_is_a_module`, which fails
when a `.rs` file in its directory is not declared, so a new test file cannot
be silently left out.

### 2. Release profile: thin LTO stays, fat LTO measured

`.cargo/config.toml` defined `[profile.release]` with `lto = "thin"`, which
overrode Cargo.toml's `lto = true` key by key. Every release since at least
2026-09-24 was built with **thin** LTO, while Cargo.toml, `ci.yml` and several
`docs/validation/` notes said fat. (`cargo build --release -v` shows
`-C lto=thin`.)

Fat against thin, `cargo build --locked --release -p fission-cli` on one runner,
A B A B:

| | thin (shipped) | fat | Change |
|---|---|---|---|
| wall | 266 s (269, 262) | 316 s (325, 307) | +19% |
| CPU | 948 s | 832 s | −12% |
| peak RSS | 1.24 GiB | 2.18 GiB | +75% |
| binary size | 29,433,880 B | 28,058,200 B | −4.7% |
| instructions executed (speed sample) | 88.267e9 | 88.273e9 | +0.007% |

Instructions are `scripts/ci/speed_compare.py` (valgrind cachegrind, six
FreshBench M1 binaries, 15 functions each); per-binary moves were within
±1.7% in both directions. Thin LTO with `codegen-units = 16` instead of 1
built in 265 s wall in run 1 but **executed 5.4% more instructions** (three of
six binaries past the 3% threshold) and gave a 34.4 MB binary.

Output identity: the three CLIs, and the thin one run a second time as a
control, decompiled the first twelve stripped speed-sample binaries
(`decomp --all --limit 200`, 2,213 functions). With the timing fields
(`decomp_sec` and other `*_sec`/`*_ms`/`*_stats` keys) removed, all four
outputs hash the same (run
[46991106015](https://github.com/fission-systems/Fission/actions/runs/46991106015)).
Comparing raw stdout reports every pair as different, the control included,
because of those timing fields.

Decision: keep thin. Fat buys 1.4 MB of binary for 50 s more release wall time
and nearly 1 GiB more peak memory, and no runtime. All profiles now live in Cargo.toml
only; `xtask`'s `build_profiles_are_defined_only_in_cargo_toml` fails if a
`[profile` appears in `.cargo/config.toml` again.

### 3. Linker — nothing to change

Linux: Rust 1.90 and later link `x86_64-unknown-linux-gnu` with the bundled
`rust-lld` by default, so CI already uses LLD. mold, A B A B against that
default (RUSTFLAGS `-C link-arg=-fuse-ld=mold`):

| | default (rust-lld) | mold | Change |
|---|---|---|---|
| clean, wall | 421 s | 461 s (485, 436) | +9.4% |
| clean, CPU | 1,617 s | 1,610 s | −0.4% |
| touch `fission-emulator`, wall | 125 s | 143 s | +14.6% |

No gain; not adopted. macOS: the default `ld-prime` was not changed.

### 4. Debug info — not changed

`debug = "line-tables-only"` instead of 1 for the dev and test profiles
(backtraces keep file and line; debuggers lose variables):

| Linux, A B A B | debug = 1 | line-tables-only | Change |
|---|---|---|---|
| clean, wall | 429 s | 422 s | −1.5% |
| clean, CPU | 1,631 s | 1,631 s | 0.0% |
| touch `fission-pcode-ir`, wall | 230 s | 226 s | −1.7% |
| `target/` | 21.5 GiB | 16.3 GiB | −24% |

Together with section 1, `target/` goes from 21.5 to 8.0 GiB (−63%), and the
times are those of section 1 alone. Debug-info generation is not where the
time goes, and on macOS (`split-debuginfo = "unpacked"`, the debug info stays
in the object files) `target/` barely moved in run 1 (4.5 → 4.4 GiB). The
default stays `debug = 1`. On a Linux machine short of disk,
`CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only`
gives the quarter back without touching anyone else.

`split-debuginfo = "unpacked"` on Linux and `debug = 0` were measured in run 1
only; they are not reported because that run cannot separate them from the
runner.

### 5. Disk on the development machine

Measured 2026-12-03 on the maintainer's machine (read-only):

- The main checkout's `target/` was 62 GiB: `debug/incremental` 27.7 GiB,
  `debug/build` 23.7 GiB, `debug/deps` 7.9 GiB. `debug/incremental` held 2,009
  crate directories, 50 of them for `fission_cli` alone: incremental state is
  kept per crate *variant* (features, profile, test or not, toolchain), and
  nothing removes a variant that is no longer built. Deleting
  `target/debug/incremental` is safe; the next build of each workspace crate
  is then non-incremental once.
- `cargo xtask cleanup` (report mode) found 17.0 GB of removable build
  directories in finished worktrees and 3.1 GB of finished worktrees.
- One shared `CARGO_TARGET_DIR` for all worktrees is **not** recommended:
  concurrent builds of different branches in one target directory raced and
  once tested another branch's code. Keep one target directory per worktree,
  and reclaim it with `cargo xtask cleanup --apply` (it skips any directory a
  running build uses or that was written in the last 24 hours).

Section 1 halves what each Linux worktree's test build writes; on macOS it
cuts it by about a quarter (section 6).

### 6. macOS

`macos-15` (3 CPU), A B A B on one runner. The two repeats of a side moved
12–15% apart here, more than most of the effects, so only the disk rows and
the test-file row are clear.

| One binary per crate | Base | Consolidated | Change |
|---|---|---|---|
| clean, wall | 799 s (852, 745) | 790 s (794, 785) | −1.2% |
| clean, CPU | 2,196 s | 2,163 s | −1.5% |
| `target/` after clean | 4.5 GiB | 3.2 GiB | **−28%** |
| touch `fission-pcode-ir`, wall | 395 s | 383 s | −3.1% |
| touch `fission-emulator`, wall | 181 s | 168 s | −7.2% |
| edit one emulator test file, wall | 3.5 s | 13.9 s | **+10 s** |

| line-tables-only | debug = 1 | line-tables-only | Change |
|---|---|---|---|
| clean, wall | 717 s (767, 667) | 667 s (620, 714) | −6.9%, inside the spread |
| `target/` after clean | 4.4 GiB | 4.4 GiB | −1.3% |

On macOS the linker is already fast and debug info stays in the object files,
so per-binary link cost is small: consolidation is a disk change there, not a
time change, and editing one test file in a large suite costs about 10 s more
with `CARGO_INCREMENTAL=0` (the measurement's setting; the default local
build is incremental, which was not measured).

## Compiler settings for build-host packages and slow tests

Measured 2026-12-25 at `e3b5641da` on 4-vCPU `ubuntu-latest` runners (rustc
1.101.0), one runner per variant, A B A B, each side from an empty target
directory and user cache, no sccache or rust-cache, `CARGO_INCREMENTAL=0`.
Values are the mean wall time of two runs; compare the two sides of one row,
since each variant ran on a different CPU model
(run [51637173224](https://github.com/fission-systems/Fission/actions/runs/51637173224)).

| Change | What was timed | Before | After | |
|---|---|---|---|---|
| `opt-level = 0` for build-host packages | `nextest run --workspace --no-run`, clean | 760.8 s | 711.8 s | -6.4% |
| | `clippy --workspace --all-targets`, clean | 162.2 s | 120.7 s | -25.6% |
| test `opt-level = 3` for `fission-sleigh`, `-pcode-ir`, `-util`, `-emulator` | clean build | 928.6 s | 979.4 s | +5.5% |
| | test run (11,085 tests) | 1029.7 s | 968.3 s | -6.0% |
| | build and tests | | | -0.5% |
| | rebuild after touching `fission-pcode-ir` / `fission-sleigh` | | | +11.6% / +13.2% |
| test `opt-level = 2`, same crates | build and tests | | | -0.5% |
| | rebuild after touching `fission-pcode-ir` / `fission-sleigh` | | | +9.4% / +11.4% |

Adopted: the build-host setting (`[profile.dev.package]` in `Cargo.toml`).
Rejected: the test settings, whose faster tests only pay back the slower build
and which slowed the rebuilds measured (after touching `fission-pcode-ir` or
`fission-sleigh`).

The two runs behind the adopted rows: `nextest` 770.8 and 750.8 s before,
719.0 and 704.5 s after; `clippy` 161.1 and 163.3 s before, 120.0 and 121.3 s
after. Runs got faster over time, which favours the second side of A B A B by
about 1%. Rebuilds after touching `fission-cli` or `fission-midend-core` showed
no slowdown from the unoptimized macros.

Limits of the adopted setting:

- A new toolchain or an empty target directory compiles these packages; a new
  `Cargo.lock` rebuilds only what changed. A job that restores its dependencies
  from rust-cache is therefore expected to gain little or nothing, and a build
  with sccache hits less than above. Neither was timed.
- Not measured on the development machine.
- The measured list had four more names. `unicode-ident` and `getrandom` are
  runtime dependencies on some target or version, `miette-derive` is no longer
  in the tree, and `rustversion` is not built on Linux. So the percentages are
  for a slightly longer list, on a tree that still built `miette-derive`.
- The list covers the default-feature Linux build. Some feature-on and wasm
  builds have further host-only packages, which stay optimized.

The list is by name, so check it when dependencies change. Compare the unit
graph with and without the list, for each target (nothing is compiled):

```bash
for t in x86_64-unknown-linux-gnu x86_64-pc-windows-msvc aarch64-apple-darwin \
         wasm32-wasip1 wasm32-unknown-unknown aarch64-linux-android; do
  RUSTC_BOOTSTRAP=1 cargo test --workspace --all-features --no-run --locked \
    --unit-graph -Z unstable-options --target "$t" > "units-$t.json"
done
```

Only units whose `platform` is `null` (host units) may differ. Pass `--target`
for the host triple too: without it every unit has a null platform and the
check cannot fail.

## Sharing compiled crates between local worktrees

The development machine compiles through sccache (`~/.cargo/config.toml`), and
with 0.12.0 a new worktree or target directory reuses little. Measured
2026-12-25 on a scratch crate with eight cacheable crates (path and registry
dependencies), **not on Fission**, with a private `SCCACHE_DIR` and server, and
`CARGO_INCREMENTAL=0`; hits are those of the second build:

| sccache | Second build | Rust hits |
|---|---|---|
| 0.12.0 | linked worktree at another path | 4 of 8 |
| 0.12.0 | same sources, new `--target-dir` | 4 of 8 |
| 0.12.0 | same sources, new `CARGO_TARGET_DIR` | 0 of 8 |
| 0.23.0 | linked worktree at another path | 4 of 8 |
| 0.23.0, `SCCACHE_BASEDIRS_GIT_ROOT` | linked worktree at another path | 8 of 8 |
| 0.23.0, `SCCACHE_BASEDIRS_GIT_ROOT` | same sources, new `CARGO_TARGET_DIR` | 8 of 8 |

Test harnesses, binaries, build scripts and (by default) proc macros are never
cached, and neither is an incremental compile, which is what a `dev` or `test`
build of a workspace crate is. The gain is in registry dependencies and, under
`quick-release` and `release`, in the workspace libraries.

### On Fission

Measured 2026-12-25 at `e3b5641da` on GitHub `macos-15` runners (3-core M1,
7 GiB, rustc 1.101.0), not on the development machine. A linked worktree at
the same commit, with no edits, is built after another one has filled an empty
cache. Wall seconds; a pair is two samples. `quick-release` comes from runs
[51637911581](https://github.com/fission-systems/Fission/actions/runs/51637911581) and
[51663713810](https://github.com/fission-systems/Fission/actions/runs/51663713810), the test
build from the second only (the first had incremental compilation off, which
cargo does by itself in CI).

| What was timed in the second worktree | No sccache | 0.12.0 | 0.23.0, git root | and `SCCACHE_ALLOW_INCREMENTAL` |
|---|---|---|---|---|
| `quick-release` build of `fission-cli` (two runs) | 439, 379 | 435, 396 | 136, 127 | 117, 113, 132 |
| test build of `fission-pcode` | 388, 318 | 292, 315 | 301, 293 | 133, 136 |
| then the first edit of `fission-pcode-ir` | 15, 15 | 12, 13 | 12, 15 | 159, 165 |
| then a second edit | 12, 11 | 9, 11 | 9, 9 | 15, 15 |

- **`quick-release`:** the upgrade makes a second worktree's build about three
  times faster. With 0.12.0 it is no faster than without a cache. A branch that
  changes crates rebuilds them and what depends on them; that was not measured.
- **Test build of `fission-pcode`:** no difference between 0.12.0 and 0.23.0 is
  visible; one configuration alone gave 388 and 318 s. `dev` builds were not
  measured.
- **`SCCACHE_ALLOW_INCREMENTAL`: do not set it** (measured as `cache`). The
  second worktree's test build halves, and the first edit after it then costs
  about 160 s instead of 13 s. The test binary also named the other worktree's
  sources.
- **A cold cache costs time:** the first worktree's `quick-release` build took
  410 and 404 s without sccache, 488 and 528 s with 0.12.0, and 451 and 477 s
  with 0.23.0.
- **`SCCACHE_CACHE_PROC_MACROS`:** the last column also sets it; under
  `quick-release`, where only that setting differs, it showed no consistent gain.

`.cargo/config.toml` sets `SCCACHE_BASEDIRS_GIT_ROOT=true` in `[env]`. In
sccache v0.23.0 the client reads its environment (`src/cmdline.rs`) and sends
it with every compile (`request_compile`, `src/commands.rs`); the server
decides from that copy (`compile_uses_git_root`, `src/compiler/basedirs.rs`,
called by `generate_hash_key` in `src/compiler/rust.rs`). The server's own
environment is not consulted, so the setting needs no restart. 0.12.0 here and
the 0.10.0 that CI installs ignore it. Checked with 0.23.0 on a scratch
workspace: with the variable only in `[env]` and a server started without it, a
linked worktree hit 3 of 3 path crates; without `[env]`, 0 of 3.

A library shared this way keeps the paths of the checkout that compiled it, so
a debugger or profiler can show another checkout's sources, above all under
`profiling`. In the runs above the one test binary inspected and the
`quick-release` `fission_cli` held no path of the first worktree with the
git-root setting alone, although some cached `.rlib` files did; neither build
put a cached workspace library with debug info into a binary. For the same
reason library code may not bake `env!("CARGO_MANIFEST_DIR")` in
(`scripts/check/ci_hygiene.py`, `manifest-dir`).

### Upgrading the machine

Machine-wide, so not part of any branch. Build the new version aside first, so
that the server is stopped for seconds rather than for the length of a build:

1. ```bash
   RUSTC_WRAPPER= cargo install sccache --version 0.23.0 --locked \
     --root "$HOME/.cache/sccache-upgrade/root" \
     --target-dir "$HOME/.cache/sccache-upgrade/target"
   ```
   Running builds are unaffected. The empty variable builds without the wrapper
   that `~/.cargo/config.toml` sets.
2. Wait until `pgrep -lx 'cargo|rustc'` prints nothing: every session shares one
   server, and stopping it can fail builds in flight. (`pgrep -f` would also
   match the server itself, whose path contains `.cargo`.)
3. Stop the old server with the old client, then install over it. The second
   install reuses the first one's build:
   ```bash
   sccache --stop-server &&
     RUSTC_WRAPPER= cargo install sccache --version 0.23.0 --locked \
       --target-dir "$HOME/.cache/sccache-upgrade/target"
   sccache --version
   ```
   `~/.cache/sccache-upgrade` can be deleted afterwards.
4. No machine setting has to change. A checkout shares only once it has the
   `SCCACHE_BASEDIRS_GIT_ROOT` line in its `.cargo/config.toml`; do not set the
   variable machine-wide, since older branches bake checkout paths into library
   code. Leave `SCCACHE_ALLOW_INCREMENTAL` unset.
5. To check, with nothing else building: build `fission-cli` under
   `quick-release` in one worktree, run `sccache --zero-stats`, and build it in
   a second worktree of the same commit. `sccache --show-stats` should count
   almost no Rust misses (1 in the runs above, 57 with 0.12.0).

## Test start-up and feature sets (2026-12-25)

Measured on a 4-vCPU (2-core) Google Compute Engine VM, rustc/cargo 1.100.1,
on main `8e3aa980c`. This machine is much slower than the hosted runners above,
so compare only within this section.

Baseline: clean `cargo nextest run --workspace --locked --no-run` 27 min 16 s
(6,305 CPU-s); the run itself 1,805 s (11,114 tests, 7,209 test-seconds).

**`.sla` loading.** nextest runs every test in its own process, so every test
that lifts an instruction loads a `.sla` again. Decoding one allocated a
`BTreeMap` per element and walked the whole tree about twenty times. Attributes
are now a `Vec`, and the tree is indexed by id once.

| | before | after |
|---|---|---|
| one emulator test (`ttd_travel`, warm, 3 runs each) | 0.99 s, 333 MB | 0.71 s, 225 MB |
| decode all 381 cached `.sla` (quick-release, 1 run each) | 251 s, 1.44 GB | 184 s, 1.15 GB |
| full test run, 1 run each | 1,805 s | 1,511 s |
| `fission-emulator` `integration`, test-seconds | 1,266 | 698 |

The decoded templates, register maps and userops of all 381 images were
identical before and after. All "after" numbers in this table are from the
commit that made this change alone, before `main` with #2898 was merged into
the branch and before the changes below: the 1,511 s is not a measurement of
the branch as merged. Suites that do not load a `.sla` moved by under 1% in the
same two runs (`fission-pcode` 148 to 148 test-seconds).

**`rhai` at opt-level 0 in dev and test.** Rebuilding `rhai` and
`fission-script`: 181 CPU-s at 3, 118 at 1, 37 at 0. `fission-script`'s
slowest test binary took 0.09 s at 3 and 0.43 s at 0.

**Tried, not kept.** `fission-sleigh`, `fission-slacomp` and `fission-util` at
test opt-level 3: the five heaviest tests of the first two ran 4-16% faster,
and building those packages' tests took 680 s instead of 582 s.

**One feature set for `-p` and `--workspace`** ([ADR 0042](adr/0042-workspace-hack-for-feature-unification.md)).
`-p` selections resolved fewer features than the workspace for shared
dependencies, and built them a second time. Selecting a package for the first
time after `cargo nextest run --workspace --no-run`:

| | before | after |
|---|---|---|
| `-p fission-decompiler` | 346 s, 18 units | 1 s, 0 units |

With the change, `-p` for `fission-emulator`, `fission-pcode`, `fission-cli`,
`fission-core` and `fission-solver` also compiled nothing (under 1 s each).
Each variant stays cached once built, so this saves the first build of a
selection, the second compile after an edit, and disk; it does not shorten a
clean workspace build.

## What was not done

- **Splitting `fission-pcode`**: CI is CPU-bound (concurrency 3.98/4), so a
  shorter critical path does not shorten it.
- **`zstd-sys`**: its build script compiles the C library on every clean
  build (61–69 s of the first minute); dropping the dependency is a
  dependency-reduction decision, not a build setting.
- **sccache writes from main only**: suggested by the cache-pressure work in
  #1541; not measured here.
