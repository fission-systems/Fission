# debug/1 Contract Implementation Plan (ADR 0041 Phase 2A)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the `debug/1` wire contract in `fission-plugin-api` (document, Rust types, JSON Schema, transcripts) so that Fission's provider host and adapter can depend on it.

**Architecture:** All work is in the `fission-plugin-api` repository and is additive to `debug/1`. A `debug` module in `fission-plugin-protocol` holds the typed params, results and events; one schema file and a set of transcripts describe the same shapes; tests hold the three together. No provider or host changes behaviour.

**Tech Stack:** Rust 1.88 (MSRV), `serde`, `serde_json`; Python 3 standard library for the schema test.

**Spec:** `docs/adr/0041-native-debugger-provider.md` (this repository), section 4 and section 2; `fission-plugin-api` `docs/rfcs/0001-general-extension-protocol.md` sections 5, 6 and 7.1.

Phase 2B (the `fission-provider` crate, the adapter and `--provider`) gets its own plan once this contract is merged.

## Global Constraints

- Within `debug/1`, changes are additive only: new methods, new optional params gated by a feature, new result fields, new feature keys.
- A callee rejects unknown params with `invalid_params`. A caller ignores unknown result fields.
- `fission-plugin-protocol` depends on `serde` and `serde_json` only. MSRV 1.88.
- Addresses are canonical lowercase `0x` hex strings; bytes are lowercase hex.
- No new dependency in Rust or Python.
- Everything in the repository is in English, except the `AGENTS.md` files, which stay Korean.

## Review Focus

- A caller sends a feature-gated param (`out`) to a provider that does not advertise it: the answer is `invalid_params`, never a silent step over or in.
- A target whose context ids are strings (`"cpu:0"`): the id comes back unchanged.
- `{"running": true}` and a `Stop` answer the same method: neither is read as the other.
- A newer provider sends an event type this version does not know: the caller keeps the session.
- An address in the wrong spelling (`0X10`, `10`, uppercase digits): the schema rejects it.

## Contract decisions

Fixed here because ADR 0041 leaves the exact shapes to the implementer.

| Method | Params | Result |
|---|---|---|
| `debug.capabilities` | `{}` | Fission's capability report, unchanged: at least `schema_version`, `backend`, `availability`, `operations` |
| `debug.launch` | `program`, `args?` | `{pid}` |
| `debug.terminate` | `{}` | `{}` |
| `debug.step` | `context`, `over?` (`features.step_over`), `out?` (`features.step_out`) | `Stop`, or `{"running": true}` from a provider with `features.async_step` |
| `debug.events.poll` | `timeout_ms` | `{"event": Event \| null}` (`features.pull_events`) |
| `debug.signal.get` | `{}` | `{"signal": u32 \| null}` |
| `debug.signal.discard` | `{}` | `{"signal": u32 \| null}`, the one discarded |
| `debug.modules.report` | `{}` | Fission's `ModuleListReport`, field for field, `null` kept |
| `debug.identity` | `session_id` | `{"identity": Identity \| null}` |
| `debug.breakpoint.enable` | `id`, `enabled` | `{"changed": bool}` |
| `debug.memory.allocate` | `size`, `address?` | `{address}` |
| `debug.memory.free` | `address` | `{}` |
| `debug.memory.protection.get` | `address` | `{protection}` (the target OS's constant) |
| `debug.memory.protection.set` | `address`, `size`, `protection` | `{}` |
| `debug.modules.exports` | `base` | `[{name, address, ordinal?}]` |
| `debug.modules.imports` | `base` | `[{module, name?, ordinal?, address}]` |

- Module mappings go in a new method, not in `debug.modules.list`: that result is an array, which cannot gain report-level fields.
- `ContextId` is an integer or a string, opaque to the caller. The reference provider uses integers; RFC 0001's example uses strings.
- `Context` gains `start_address?`, `is_main?`, `suspended?`. `Stop` gains `first_chance?`.
- `Event` is tagged by `type`: `stop {stop}`, `process_created {pid, context}`, `thread_created {context}`, `thread_exited {context}`, `module_loaded {base, name}`, `module_unloaded {base}`, `output {message}`. A caller ignores a type it does not know. A process exit is a `stop` with reason `exited`.
- `features.running_access`: register and memory requests on a running target pass the backend's own answer instead of `bad_state`.
- With `features.pull_events` nothing is pushed: stops and events arrive only as results of `debug.events.poll`.

---

### Task 1: Amend RFC 0001 and write the namespace document

**Files:**
- Modify: `docs/rfcs/0001-general-extension-protocol.md` (status line; new subsection in 6.2; 7.1)
- Create: `docs/namespaces/debug.md`
- Modify: `docs/PROTOCOL.md` (one pointer to the namespace document)

**Interfaces:**
- Produces: the method, feature and type names that Task 2 implements, as the table above gives them.

- [ ] **Step 1: Amend the RFC.** Status line gains "Amended 2026-12-25 (Fission ADR 0041)". Section 6.2 gains "Built-in provider": it is the host's own executable, is selected without a flag and never discovered; it inherits the host's environment, working directory and stdio; it connects back over a one-connection endpoint (Unix socket in a new 0700 directory; loopback TCP with a single-use token on Windows); the token is in neither the argument list nor the target's environment; the handshake rejects a different version; it never exits holding a live target. Section 7.1 points to `docs/namespaces/debug.md` and states the four features.
- [ ] **Step 2: Write `docs/namespaces/debug.md`.** Every method, param, result, type, feature and state rule of `debug/1`, including the 14 base methods as the reference provider serves them.
- [ ] **Step 3: Check the links resolve and `python -m unittest discover -s tests` still passes.** Expected: the same result as before the change.
- [ ] **Step 4: Commit** — `docs(rfc): amend RFC 0001 for the built-in debugger provider`. Open PR A1.

### Task 2: Typed `debug/1` contract in the protocol crate

**Files:**
- Create: `crates/fission-plugin-protocol/src/debug.rs`
- Modify: `crates/fission-plugin-protocol/src/lib.rs` (`pub mod debug;`)
- Create: `crates/fission-plugin-protocol/tests/debug_contract.rs`
- Modify: `crates/fission-plugin-protocol/AGENTS.md`, `README.md`

**Interfaces:**
- Produces: `debug::NAMESPACE = "debug"`, `debug::VERSION = 1`, `debug::METHODS: &[&str]` (29 names: the 14 base methods and the 15 new ones above), `debug::STOPPED = "debug.stopped"`; `debug::ContextId`, `Context`, `Stop`, `StepResult`, `Event`, `ModuleReport`, `Identity`, and one `<Name>Params` / `<Name>Result` type per method, params with `deny_unknown_fields`.

- [ ] **Step 1: Write the failing tests** in `tests/debug_contract.rs`:
  - `a_param_the_method_does_not_take_is_rejected`: `StepParams` from `{"context":1,"verify":true}` is an error.
  - `a_string_context_id_comes_back_unchanged`: `"cpu:0"` and `7` round-trip.
  - `a_running_answer_and_a_stop_are_not_confused`: `{"running":true}` → `StepResult::Running`; a full stop → `StepResult::Stopped`.
  - `an_unknown_event_type_is_tolerated`: `{"type":"firmware_reset"}` → `Event::Unknown`.
  - `a_module_report_keeps_its_nulls`: a report with `"device": null` serializes back to the same JSON.
- [ ] **Step 2: Run `cargo test -p fission-plugin-protocol --test debug_contract`.** Expected: FAIL to compile, `debug` not found.
- [ ] **Step 3: Implement `src/debug.rs`** with a crate doc example that round-trips a `Stop`.
- [ ] **Step 4: Run `cargo test -p fission-plugin-protocol`.** Expected: PASS, including doc tests.
- [ ] **Step 5: Commit** — `feat(protocol): type the debug/1 contract`.

### Task 3: Schema, transcripts and the checks that hold them together

**Files:**
- Create: `schemas/debug/1/debug.schema.json`
- Create: `tests/transcripts/debug/session.jsonl`, `native.jsonl`, `errors.jsonl`
- Create: `crates/fission-plugin-protocol/tests/debug_transcripts.rs`
- Create: `tests/schema_check.py`, `tests/test_debug_schema.py`
- Modify: `tests/test_transcripts.py` (the host replay takes `analysis` transcripts only)
- Modify: `crates/fission-provider-windbg/tests/integration.rs`

**Interfaces:**
- Consumes: the types and `debug::METHODS` of Task 2.
- Produces: a transcript line format identical to `analysis/`: `{"send": …, "expect": …}`.

- [ ] **Step 1: Write the failing tests.**
  - `every_method_has_a_transcript_turn_and_a_schema` (Python and Rust halves).
  - `every_transcript_turn_matches_the_types`: params parse into the method's params type; a result parses into the result type and serializes back to the same JSON.
  - `the_schema_accepts_every_transcript_turn` and `the_schema_rejects_a_bad_address` (`0X10`, `10`, `0xAB`).
  - `the_validator_refuses_a_keyword_it_does_not_implement`.
  - `the_namespace_document_names_every_method`.
  - In the WinDbg provider: `every_advertised_method_is_in_the_contract` and `a_step_param_it_does_not_advertise_is_refused` (`out`).
- [ ] **Step 2: Run them.** Expected: FAIL, no schema and no transcripts. The two provider tests may pass at once: they pin behaviour that already holds.
- [ ] **Step 3: Write the schema, the transcripts and `schema_check.py`** (subset: `type`, `properties`, `required`, `additionalProperties`, `items`, `enum`, `const`, `oneOf`, `$ref` to `#/$defs/`, `pattern`, `minimum`).
- [ ] **Step 4: Run `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --workspace`, `PYTHONPATH=python python3 -m unittest discover -s tests -v`.** Expected: all pass.
- [ ] **Step 5: Commit** — `test(protocol): hold the debug/1 types, schema and transcripts together`. Open PR A2, stacked on A1.
