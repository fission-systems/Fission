# RFC: binary static checks on top of `leads` (CWE checkers, SARIF, emulator observation)

- **Status:** proposed. No code in this PR.
- **Date:** 2026-12-05
- **Surface:** `fission_cli leads` (CLI JSON contract `fission.leads.v1`), plus a SARIF output mode.
- **Owner crates:** analysis in `crates/fission-static/src/analysis/call_leads/`
  (new `checks` submodule); rendering and SARIF serialization in
  `crates/fission-cli/src/cli/oneshot/leads.rs`; dynamic observation in the
  existing sandbox taint path, connected through the evidence store (ADR 0020).
- **Tracking:** #1737 (open follow-ups of `leads`).

Every number below is labelled **MEASURED** (with where it came from),
**REPORTED** (measured by another session, not re-run here) or **ESTIMATED**.
This RFC makes no precision or recall claim; producing the first ones is
Phase 1.

## 1. Problem

"SAST" usually means source analysis (CodeQL, Semgrep). Fission's users have a
binary and no source: firmware, closed-source viewers, bug-bounty targets. The
question they ask is the one `leads` was built for (#1737):

> Which call sites of dangerous routines can receive data that came from an
> input source, and where did each relevant argument come from?

`leads` answers it today as a **lead list for manual review, never a
vulnerability verdict**. What it does not do:

1. **Classify.** Every sink site is reported the same way. A `strcpy` whose
   source is a string literal shorter than the destination frame slot and a
   `system` whose command is built from `recv` bytes sit in one list. On real
   targets that list is long: the bug-bounty pilot reported 1,103 sink sites in
   one router daemon before the discovery fix in #1776 (**REPORTED**, RAX50
   `upnpd`; not re-measured here; PR #1776 reports 1,005 of them were
   `outside_discovered_function`, so most were not analysed at all before
   that fix). Once every site is analysed, the list is that long and
   unclassified, and the user triages it by hand.
2. **Speak a format other tools read.** CI systems and code-scanning UIs read
   SARIF 2.1.0. `leads` emits only its own JSON. SARIF appears in this repo
   only as a word in `PROJECT.md` (**MEASURED**: `git grep -i sarif`).
3. **Say whether anything was ever observed.** A static lead is a
   possibility. The emulator can show that input bytes actually reached the
   checked argument in a run, but nothing connects the two.
4. **Know its own error rate.** There is no labelled corpus run, so nobody
   can say how many leads are noise or how many known bugs are missed.

### What this is not (and why #275 was not planned)

#275 proposed an automatic "vulnerability hunter" with solver-synthesised
exploit payloads and was closed NOT_PLANNED on 2026-11-08. This RFC keeps the
parts that fit the project's rules and drops the rest:

- No verdicts. The strongest tier says "input reached this argument in this
  emulator run", never "exploitable" or "vulnerable".
- No exploit or PoC synthesis.
- No claim before measurement (Phase 1 comes first).

## 2. Goals and non-goals

Goals:

- Named, versioned **checks** over the facts `leads` already computes, each
  mapped to a CWE, each with a written rule a reviewer can verify by hand.
- **SARIF 2.1.0** output of leads and checks, deterministic and diffable.
- An **observation tier**: an emulator run that saw input-derived bytes in
  the checked argument at the sink call site, recorded as evidence.
- **Measured** per-check precision and recall on a labelled corpus, reported
  with counts, before any check is described as useful.

Non-goals:

- **No source analysis.** CodeQL and Semgrep own that; a user with source
  should use them.
- **No verdicts.** No result says "vulnerable", "safe" or "exploitable".
- **No host execution.** Only Fission's emulator runs target code. Corpus
  binaries are compiled, never run on the host.
- **No new dependencies.** SARIF is JSON; `serde`/`serde_json` are already in
  the workspace.
- **No name or address branches in the analysis.** Routine contracts stay
  table data in `catalog.rs`, as they are now; the analysis looks names up
  there and never branches on them (AGENTS.md core rule 2, Pass-Gate Lint).
- **No second taint engine.** Static checks read `leads` facts; dynamic
  observation reuses `sandbox --taint`.

## 3. What exists today

All **MEASURED** from `origin/main` at the time of writing.

| Piece | Where | What it gives a check |
|---|---|---|
| Sink catalog | `call_leads/catalog.rs` `DEFAULT_SINKS` | 20 entries: `system`, `popen`, six `exec*`, `strcpy`, `strcat`, `strncpy`, `memcpy`, `sprintf`, `vsprintf`, `snprintf`, `__strcpy_chk`, `__strcat_chk`, `__memcpy_chk`, `__sprintf_chk`, `__snprintf_chk`; each with checked slots and an optional `format_slot` |
| Source catalog | `catalog.rs` `DEFAULT_SOURCES` | 8 entries: `recv`, `recvfrom`, `recvmsg`, `read`, `fread`, `fgets`, `gets` (out-buffer) and `getenv` (return) |
| Propagators | `catalog.rs` `PROPAGATORS` | routines that copy data into a destination buffer (followed when a local buffer reaching a sink was filled by one) |
| Argument origin | `call_leads/model.rs` `OriginKind` | `StringLiteral{address,text}`, `Constant{value}`, `DataAddress`, `CodeAddress`, `FrameAddress{offset}`, `Parameter{index}`, `CallReturn{call_site,callee}`, `Global{address}`, `Memory{base}`, `Unknown{reason}` |
| Unknown reasons | `model.rs` `UnknownReason` | 17 reasons, including `FormatNotLiteral`, `LoopCarried`, `LiftIncomplete`, `OutsideDiscoveredFunction`, `BudgetExhausted` |
| Call paths, coverage | `model.rs` `CallPath`, `LeadsCoverage` | which caller chain reaches a source, and how many sink sites were analysed |
| Dynamic taint | `fission_cli sandbox --taint` | per-run taint labels in the emulator, with completeness fields (`control_tracking_complete`) |
| Evidence store | `fission_cli evidence import/explain` (ADR 0020) | runtime facts kept apart from static output, read only when asked |
| Emulator fuzzing | `fission_cli fuzz` (feature `fuzz`) | inputs that drive a function or program; crash records with fault address (from docs/CLI.md and the fuzz RFC, not re-run here) |

Known limits of `leads` (docs/CLI.md, "Source-to-Sink Leads") that every check
inherits:

- No points-to analysis: a buffer writer is matched to a sink argument only by
  an identical frame offset.
- Heap and global data flow are not followed.
- An internal callee's return value is not descended into (#1737 follow-up).
- Indirect calls count only when the xref index resolved them.

Each check in §4 states which of these limits makes it miss bugs.

## 4. Checks (v1)

A check is a pure function from one `SinkSite` (with its argument origins and
call paths) to zero or one **result**. It adds no data flow of its own. Every
result carries: `check` id, CWE id, the sink site, the argument slot(s) that
matched, the origin chain that matched, and a `basis` string naming the rule
clause that fired. A site whose deciding origin is `Unknown` produces a result
with `status: "unknown"` and the reason, never silence.

| Check id | CWE | Rule (fires when) | Needs | Misses because of |
|---|---|---|---|---|
| `command-from-input` | CWE-78 | a command slot of `system`/`popen`/`exec*` has an origin chain ending at a source | nothing new | global/heap config strings; callee returns |
| `command-not-literal` | CWE-78 | a command slot's origin is anything but `StringLiteral` (no source required) | nothing new | (lower priority tier of the above) |
| `format-not-literal` | CWE-134 | a `format_slot` origin is not `StringLiteral` | catalog data: `printf`, `fprintf`, `vprintf`, `vfprintf`, `syslog`, `dprintf` and `_chk` forms as format sinks | format strings in writable globals |
| `stack-copy-unbounded` | CWE-121 | destination origin is `FrameAddress`; source origin chain ends at a source or is not a literal; the routine has no length bound (`strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`) | frame room (below) | heap destinations (CWE-122) are out of scope |
| `stack-copy-length` | CWE-121 | destination is `FrameAddress`; length slot is a `Constant` larger than the frame room, or originates at a source | frame room | lengths computed by arithmetic (needs Phase 5) |
| `dangerous-routine` | CWE-242 | any call to `gets` | catalog data | (none; informational) |

**Frame room.** For a `FrameAddress{offset}` destination, the bytes between
the destination and the saved return address are an upper bound on what can
be written without leaving the frame. **ESTIMATED design, not checked against
code:** the return-address location would come from the cspec (entry stack
pointer on x86/x86-64, the link register spill slot elsewhere), so the rule is
written once (ADR 0009). Whether `fission-cspec` already exposes that location
is a Phase 3 prerequisite to check. Where the cspec cannot place it, the check
reports `unknown` with the reason. A literal source whose
length plus the terminator fits the room **suppresses** the result; that is
the main noise filter and the first thing Phase 1 measures.

**Not in v1** (each needs analysis `leads` does not have):

- CWE-190 into an allocation size (arithmetic provenance on the length slot).
- CWE-252 unchecked return value (a def-use query on the return register, not
  a source-to-sink question).
- CWE-416/415 use-after-free and double free (a heap model).
- CWE-122 heap overflow (allocation size facts).

## 5. Result tiers

| Tier | Meaning | Produced by |
|---|---|---|
| `lead` | a check's static rule fired | Phase 3 checks |
| `unknown` | the deciding fact is `Unknown`; the reason is kept | Phase 3 checks |
| `observed` | in one emulator run, bytes labelled as coming from the source were present in the checked argument (or the memory it points to) when the sink call instruction executed | Phase 4, from the evidence store |

`observed` is evidence of reachability in that run, with the run's inputs,
budget and taint completeness attached. It is still not a verdict: a tainted
command string can be sanitised by the callee's own policy, a tainted
`strcpy` source can be shorter than the room. A run that hit an
unimplemented operation or an HLE miss before the sink never produces
`observed` (same rule as `fuzz`'s emulator stops).

## 6. Output

### JSON

Results are additive to `fission.leads.v1`: a new top-level `checks` array and
a `check` summary in `coverage` (sites checked, results per check, unknowns per
reason). Whether additive fields keep `v1` or bump to `v2` is D5.

### SARIF 2.1.0 (proposed `leads --format sarif`)

| SARIF | From |
|---|---|
| `tool.driver.rules[]` | one rule per check id, with `relationships` to the CWE taxonomy entry |
| `result.ruleId` | check id |
| `result.kind`, `result.level` | see "kind and level" below (D9) |
| `result.locations[0]` | `physicalLocation.artifactLocation.uri` = the binary, `physicalLocation.address.absoluteAddress` = the call site (a non-negative integer in SARIF, not a hex string; the hex form goes in `address.fullyQualifiedName` or `properties`); plus a source `region` when DWARF line mapping exists for the call site |
| `result.codeFlows[0].threadFlows[0]` | the call path from the source call site through each caller to the sink call site |
| `result.partialFingerprints` | a Fission key: a hash of check id, sink name, slot, and the containing function's byte hash, so results survive a rebuild that moves addresses (D7) |
| `result.properties` | the origin chain, tier, and for `observed` the evidence record id |

Output is sorted by call site address, then check id, so two runs on one
binary produce identical bytes.

**kind and level.** SARIF 2.1.0 §3.27.10 allows a `level` other than `none`
only with `kind: "fail"`. `kind: "review"` ("requires review by a human user
to decide if it represents a problem") is the honest value for a lead, but
then `level` must be `none`. GitHub code scanning documents only `level`
(`note`, `warning`, `error`) and does not list `kind`. So the two goals
conflict:

- **A:** `kind: "fail"` with `level: "warning"` (lead) / `"note"` (unknown),
  and the message and `properties` saying "lead for review, not a verdict".
  Rendered by GitHub; `fail` reads as a verdict to a SARIF-aware tool.
- **B:** `kind: "review"`, `level: "none"`. Faithful to "never a verdict";
  GitHub's display of such results is not documented.

Recommendation: **B** by default, **A** behind an explicit
`--sarif-profile github` (D9). Either way, a Phase 2 unit test checks the required
properties and the §3.27.10 kind/level rule; validation against the OASIS JSON
schema is a manual step with an external validator, not a new dependency.

**GitHub code scanning needs a source location.** Its SARIF documentation marks
`physicalLocation.artifactLocation.uri` and `region.startLine` as required and
says code scanning uses only the `primaryLocationLineHash` partial fingerprint.
A binary-only result (uri = the binary, no line) is therefore expected to be
rejected or not displayed, and the Fission fingerprint key is ignored there.
For GitHub, a DWARF-mapped `region` is a **requirement**, not an extra: only
call sites with a line mapping can be uploaded there. Results without one stay
in the SARIF file for other consumers. D4 only confirms this documented
behaviour with one upload.

## 7. Emulator observation (Phase 4)

For a lead whose call path starts at a program entry that reads stdin or a
file the sandbox can supply:

1. `sandbox --taint` runs the program with mocked input and stops at the sink
   call site's address.
2. At that instruction it reads the checked argument slot (cspec argument
   register or stack slot) and, for pointer arguments, the bytes it points to
   up to the routine's contract (NUL for strings, the length slot for
   `memcpy`), and records which carry source labels.
3. The record goes into the evidence store with the run's input digest,
   budget and `control_tracking_complete`; a proposed `leads --evidence STORE` option reads it
   back and upgrades matching results to `observed`.

Network daemons and functions reachable only from callbacks are the common
case on firmware; most leads there will have no harness. The report counts
leads with no harness rather than hiding them. `fuzz` can later drive a
function-level harness (`--name`) toward a sink, but that is not in v1.

## 8. Measurement plan (Phase 1, before any check ships)

### Corpus

- **Juliet C/C++ (NIST SARD).** Each test case has a `bad` function with the
  flaw and `good*` variants without it, across flow variants. Use the
  Linux-buildable subset of the CWE-78, CWE-134, CWE-121 and CWE-242 test
  cases whose input variants match the default sources (`fgets`, `recv`/socket,
  environment, file). Compile on a Linux runner or the Azure VM with gcc and
  clang at -O0 and -O2, with and without debug info. Binaries are compiled,
  never executed on the host.
- **Real binaries with known CVEs** in the covered CWEs, chosen by the owner
  (D3), only where redistribution is allowed or the binary stays local.

Juliet's structure and licence and cwe_checker's design are taken from their
public documentation and were not re-checked for this RFC; Phase 1 confirms
them before the first run.

### Labels and metrics

- Juliet: a result in a `bad` function at the flaw's sink = true positive; a
  result in a `good*` function = false positive; a `bad` function with no
  result = false negative; `unknown` is counted separately and never folded
  into either.
- Real binaries: precision from manual triage of a uniformly random sample
  of results (sample size stated with the result), recall against the known
  CVE call sites counted by instruction address.
- Report per check, per compiler, per optimisation level: TP, FP, FN, unknown,
  with counts, not only ratios.

### Baselines

- **`leads` as it is today** (no checks): how many sink sites per `bad` and
  `good` function. This is the number the checks must beat on noise.
- **cwe_checker** (Ghidra P-code based binary checker) on the same compiled
  set, if the owner approves installing it (D2). Fission does not link or call
  it; it is a separate measurement run.

### Overfit firewall

Juliet is regular and easy to fit. Split test cases by flow variant number
into a tuning half and a held-out half before the first run; any rule change
is justified on the tuning half and reported on both. A check that only wins
on the tuning half is not shipped. The same rules as the patch-validation
pool apply: go/stop evidence, never a target (ADR 0007).

## 9. Phasing

| Phase | Content | Done when |
|---|---|---|
| 0 | This RFC | owner decisions on §10 |
| 1 | Juliet build scripts, a scorer script, the `leads`-only baseline table | baseline table committed under `docs/validation/` with the commands |
| 2 | SARIF output of existing leads (no new analysis) | deterministic SARIF on the test binaries; required properties and kind/level unit-tested |
| 3 | `checks` submodule, catalog additions, JSON + SARIF results | per-check TP/FP/FN/unknown on both Juliet halves, compared with Phase 1 |
| 4 | Sandbox observation + evidence round trip | `observed` results on the Juliet subset that has stdin/file harnesses, with counts of leads lacking a harness |
| 5 | Later checks (CWE-190, CWE-252) and `leads` limits (callee-return descent, global flow) | separate RFCs or issues, each with its own measurement |

Each phase is its own PR. Phases 1 and 2 are independent and can run in
parallel; Phase 3 needs Phase 1's baseline.

## 10. Decisions for the owner

| # | Question | Recommendation |
|---|---|---|
| D1 | Extend `leads` (`--check`, `--format sarif`) or add a separate `scan` command? | Extend `leads`. One analysis, one contract, no parallel owner. |
| D2 | Install cwe_checker for a baseline run (download and its licence terms)? | Yes, in a container on the Azure VM, measurement only. |
| D3 | Which real CVE binaries, and may they leave the machine? | Owner picks; default local-only. |
| D4 | Upload a SARIF file to a test GitHub repository to confirm the documented handling (binary-only results dropped, DWARF-mapped results shown, `kind: review` display)? | Yes, a private scratch repository, after Phase 2. |
| D5 | Additive fields in `fission.leads.v1`, or bump to `v2`? | Keep `v1`: fields are additive and old readers ignore them. |
| D6 | Download the Juliet suite (public domain, NIST SARD) to the VM? | Yes; the archive stays off the repository, only build scripts are committed. |
| D7 | Fission fingerprint identity: function byte hash or function name + offset? (GitHub ignores it and uses `primaryLocationLineHash`.) | Byte hash: stable across rebuilds that move code, and needs no symbols. |
| D9 | SARIF `kind`/`level`: `review`+`none` (faithful) or `fail`+`warning` (GitHub-rendered)? | `review`+`none` by default; `fail`+`warning` only under `--sarif-profile github`. |
| D8 | Product wording: call it "SAST" in docs and the site? | Not before Phase 3 numbers exist; until then "binary source-to-sink checks". |

## 11. Risks

- **Noise.** The frame-room suppression is the only filter in v1. If Phase 1
  shows `good*` functions producing as many results as `bad` ones, the checks
  are not worth shipping and the RFC stops at Phase 2 (SARIF of raw leads).
- **Juliet is not real code.** Its flows are short and its sources are libc
  calls. A good Juliet score says little about firmware with vendor getters
  (`nvram_get`, `websGetVar`), which is why real binaries are a separate row
  and the vendor-getter presets stay a #1737 follow-up.
- **Optimised code.** At -O2, inlined `strcpy` becomes `memcpy` or a store
  sequence with no call. Those sites are invisible to a call-site analysis;
  Phase 1 reports how many `bad` functions lose their sink call at -O2.
- **Scope creep toward verdicts.** Wording in docs, SARIF messages and the
  site must say "lead for review", never "vulnerable"; the GitHub profile's
  `kind: fail` is a rendering requirement, and its message says so (D9).
