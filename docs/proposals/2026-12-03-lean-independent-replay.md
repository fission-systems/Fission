# Independent replay of Lean proof obligations (#1349)

**RFC:** #1349 (follow-up to #1348; builds on the M0 checker in `crates/fission-dir/src/formal.rs`)
**Code:** `crates/fission-dir/src/formal/replay.rs` and its tests
**Decision record:** [ADR 0023](../adr/0023-independent-proof-replay-shares-its-statement.md) (Accepted)
**Status:** research prototype. Nothing in the product calls it, and builds
without Lean are unaffected. Decompiler output cannot change.

## 1. Audit of the toolchain's checkers

The pinned toolchain `leanprover/lean4:v4.36.0` ships comparator inside
Lake and five kernels besides Lean's own. All are under Apache 2.0
(`LICENSES` in the toolchain):

| Kernel | Binary | Design | Mode used | Run by comparator as |
|---|---|---|---|---|
| Lean default | `bin/lean` + `lib/lean/libleanshared.so` | Lean's C++ kernel | default | always |
| Lean paranoid | `bin/leanchecker-paranoid` | Lean's kernel, extra checks | default | `--paranoid` only |
| lean4lean | `bin/lean4lean` | Lean's kernel reimplemented in Lean | default | `--paranoid` only |
| nanoda 0.4.17 | `bin/nanoda_bin` | independent Rust kernel | default | `external_kernels` or `--paranoid` |
| con-leche | `bin/con-leche` | kernel with a machine-checked soundness theorem | `--verified` | `external_kernels` or `--paranoid` |
| con-ron | `bin/con-ron` | Rust port of con-leche | `--verified` | `external_kernels` or `--paranoid` |

Behaviour that shaped the design, all observed on this toolchain:

- **`bin/lean` is a 9 KB launcher.** Lean's kernel is in
  `libleanshared.so` (238 MB). A pin on `bin/lean` alone pins nothing, so a
  kernel's identity covers every file in `Kernel::files`.
- **comparator runs an external kernel as a command.** It appends the
  export's path and treats exit status 0 as acceptance. A command that reads
  nothing (`true`) therefore "accepts". Kernels are a closed enum, resolved
  to absolute toolchain paths, never caller-supplied commands.
- **`--paranoid` runs all five additional kernels, and comparator reports
  each by name.** Lines are `Running <label> kernel on solution`, then
  `<label> kernel accepts the solution` or `… rejected the solution`, with
  `error: <label> exited with <n>` for an exit status.
- **comparator's export is a 4.5–5.9 MB NDJSON file of about 1,411
  declarations.** Almost all of them are the `BitVec` library the
  obligation depends on; the obligation itself is a few.
- **con-ron and con-leche have a `--trusted` mode,** the same checker with
  the certification work off. comparator uses `--verified`.

## 2. What was built

- **`Kernel`:** a closed set of six kernels, each with its files, its
  comparator label and its family. The families are Lean's kernel,
  lean4lean, nanoda and con-leche (con-leche with its port con-ron).
- **`ReplayProfile`:**
  - `lean()` requires Lean's kernel;
  - `independent()` requires Lean's kernel and nanoda;
  - `paranoid()` requires all six.

  `families()` counts designs, not binaries: 1, 2 and 4.
- **`LeanChecker::replay`:**
  1. resolves the sysroot through `lake env`;
  2. computes each kernel's identity (SHA-256 over its files, memoised by
     path, size and modification time);
  3. refuses to run if a `ReplayPolicy` pin does not match;
  4. writes a comparator configuration naming the required external kernels
     by absolute path, or `--paranoid`;
  5. runs comparator through the #1348 path;
  6. reads each kernel's outcome from the output.

  The outcomes are `Accepted`, `Rejected`, `Crashed` (exit ≥ 128) and
  `NotRun`. It can judge a supplied export instead of a build
  (`--solution-from-export`).
- **`decide`:** `Established` only if comparator accepted, every required
  kernel accepted, and no kernel that ran failed. There is no vote.
- **The #1348 checker now also:**
  - classifies `KernelRejected(label)` and `BadExport` separately from
    `BuildFailed`;
  - digests the challenge project before and after the run, and reports a
    change as a `CheckerError`.
- **`ReplayCache`:** a directory of established replays. A report carries
  the key of the replay that made it, and `store` takes only the report: a
  caller cannot file a report under another claim's or profile's key.
  `ReplayReport`'s assurance and key are private, so only `replay` makes
  one. The key is the SHA-256 over:
  - the statement and artifact digests, and the input judged: the
    solution's digest, or for an export replay the digest of the private
    copy comparator read;
  - the semantics version and the toolchain;
  - the axioms and the profile;
  - every required kernel's identity.

  A hit is an exact key match whose record hashes to its file name. A
  replay that was not established is never stored.

## 3. Results

### A real rewrite, independently replayed (acceptance 1)

`real_rewrites_are_replayed_by_independent_kernels` takes three rewrites
from the production `OptimizationRules::try_optimize`, each side lifted from
P-code by `formal::lift`:

- `IntMult<4>`: `x * 0 => 0`;
- `IntSLess<8>`: `x s< x => 0`, proved by `bv_decide` without SAT;
- `IntLeft<2>`.

Under each of `lean`, `independent` and `paranoid`, the assurance is
established, and every required kernel reports `Accepted`.

### Coverage and cost (acceptance 2, 6)

`replay_costs_on_the_optimizer_corpus` used an even sample of 24 rewrites
the emulator does not refute, each run with each profile in turn, on four
cores:

| Profile | Established | Latency p50 | p90 | max |
|---|---|---|---|---|
| `lean` | 24 / 24 | 4.67 s | 4.90 s | 5.92 s |
| `independent` (+ nanoda) | 24 / 24 | 4.09 s | 5.09 s | 5.44 s |
| `paranoid` (all six) | 24 / 24 | 19.01 s | 19.68 s | 22.73 s |

Every kernel accepted all 24 under every profile that ran it. **No kernel
ever disagreed.**

Each kernel alone, on one 5.9 MB export (115,015 lines), median of 3 runs.
Peak RSS is `VmHWM` sampled every 2 ms:

| Kernel | Mode | Time | Peak RSS |
|---|---|---|---|
| nanoda | default | 0.27 s | 11 MiB |
| con-leche | `--verified` | 5.63 s | 82 MiB |
| con-leche | `--trusted` | 5.83 s | 82 MiB |
| con-ron | `--verified` | 9.06 s | 137 MiB |
| con-ron | `--trusted` | 8.77 s | 123 MiB |

Each kernel also rejects a truncated export (a negative control for the
direct runs).

A cache lookup costs about 0.02 ms (144 lookups in 3.3 ms). The second
pass hit all 72 checked claims, and none of the 72 lookups for the solution
that was not checked.

**Reading the numbers:**

- nanoda costs nothing measurable at this size; the `independent` profile
  is as fast as `lean`.
- `--paranoid` costs about 4× the `lean` profile's latency. Most of that is con-ron and con-leche
  re-checking the whole `BitVec` closure for every obligation.
- con-ron's `--verified` mode costs within 4% of `--trusted` (con-leche's
  is no slower), so there is no reason to choose the unchecked mode.

### con-ron (acceptance 2)

- **Mode and version:** `--verified`, from the 4.36.0 toolchain, identity
  `f4b7f69d…`.
- **Compatibility:** it accepted every export in this work; no unsupported
  export or version mismatch occurred.
- **Failures seen:** it rejects a truncated export. Its only other failure
  modes here were the injected ones in §4.

con-ron is counted in the same family as con-leche. Requiring both adds a
second binary, not a second design.

## 4. Adversarial fixtures (acceptance 3)

`malicious_or_stale_inputs_never_establish_assurance`, under `paranoid`
unless noted:

| Input | Outcome |
|---|---|
| changed theorem type | `StatementMismatch`; no kernel runs |
| same theorem name, changed `rhs` definition | `StatementMismatch` (`Const does not match … rhs`) |
| forbidden axiom two steps away (`axiom helper` → `theorem bridge` → proof) | `IllegalAxiom(Fission.Obligation.helper)` |
| `sorry` | `IllegalAxiom(sorryAx)` |
| proof of the same statement for another artifact | `Stale` |
| nanoda binary not the pinned one | `Stale`, before comparator runs |
| truncated export, judged in place of the build | `BadExport` (`Invalid JSON …`) |
| malformed export (`forallE` renamed) | `BadExport` (`Unknown export object …`) |
| an external kernel that exits 1 (Lean accepts) | `KernelRejected(nanoda)`; not established |
| an external kernel killed by SIGSEGV | `KernelRejected(nanoda)`, outcome `Crashed { 139 }`; not established |
| an external kernel that hangs, 30 s limit | `Timeout` |
| a no-op command named as an external kernel | comparator accepts; this is why kernels are a closed set |
| a solution whose build writes `Challenge.lean` and `comparator.json` | the sandbox refuses the writes, and the project is unchanged; the same solution built outside the sandbox does overwrite both (positive control) |

Cache fixtures (Lean-free, `the_cache_answers_only_the_exact_claim_profile_and_binaries`):

- a Lean-only report is filed under its own key and nowhere else; it does
  not answer `independent`, another claim, another solution, an export of
  the same claim, or rebuilt binaries;
- a report that was not established, or has no key, is not stored;
- with Lean, every report's key equals the key of its own claim, input,
  profile and identified binaries, and an export replay is keyed by the
  export (a `replay` that keys under the wrong profile fails this);
- a record copied under another key, an edited record, and a record without
  its verdict are each `Corrupt`.

**Mutation check.** Eleven mutants of `replay.rs` were each applied alone,
and the Lean-free tests caught 10. The survivor drops the profile's name
from the cache key. It is equivalent, since the key already contains the
axioms and the required kernels, which is all a profile is.

## 5. Offline replay (acceptance 4)

A replay needs these, all local:

- the obligation, from which the challenge is regenerated;
- the solution text or its export;
- the `formal/` library;
- the pinned toolchain;
- `bwrap`.

comparator gives the build no network. No AI service or network is
involved. Every test above ran in this container from those inputs. Builds
and tests without Lean are unaffected: the Lean tests are `#[ignore]`.

## 6. Shared trust (acceptance 5)

[ADR 0023](../adr/0023-independent-proof-replay-shares-its-statement.md)
lists the components every kernel shares:

- the lift and the exporter;
- the semantics library and its tested, not proved, agreement with
  `fission-emulator`'s P-code interpreter;
- comparator's statement comparison and axiom closure;
- `leanexport`;
- the sandbox.

Independent kernels address only one risk: a kernel accepting an ill-typed
term. On this corpus no kernel disagreed, so the measured benefit is zero
findings, at about 4× the latency under `--paranoid`.

## 7. Decision (acceptance 6)

**Optional external adapter; no library integration; not adopted into the
product.** Accepted by the maintainer on 2026-12-03.

- If the #1348 checker is ever offered, the default strict profile should
  be `independent` (Lean + nanoda). It adds a second kernel design at no
  measurable cost.
- `paranoid` stays available on request; it is not a default.
- Do not link nanoda or con-ron as Rust libraries. Through comparator,
  nanoda already costs 0.27 s, and a library would add a dependency and
  move the kernel into Fission's process, against the isolation comparator
  provides.
- The cost of more checkers lies in re-checking the `BitVec` library for
  every obligation. Batching many obligations into one challenge
  (comparator takes several theorem names) would amortise that. This is
  **not measured here** and is the first follow-up.

## 8. Limitations

- **comparator is the single statement checker,** and its output text is
  the interface. A change of wording in a future toolchain would break
  per-kernel attribution. `decide` then reports a required kernel as
  `NotRun`, which fails closed.
- **The cache is as trustworthy as its directory.** A record that hashes
  correctly is believed. `replay` itself never reads the cache.
- **Two timing sources are measured differently.** The 24-sample latencies
  were measured sequentially, the #1348 corpus run with three workers; the
  two are not directly comparable.
- **Peak RSS is sampled,** not taken from `getrusage`.
- **No CI job installs Lean,** and `bwrap` needs unprivileged user
  namespaces.
