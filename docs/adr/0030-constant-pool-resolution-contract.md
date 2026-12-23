# ADR 0030: Constant-pool (`cpool`) resolution contract

**Status:** Accepted (2026-12-16, by the owner, with the answers recorded under "Owner decisions")
**Last verified:** 2026-12-15, against origin/main at `75056ec1`
**Related:** [0003](0003-fail-closed-loader-policy.md) (fail closed), [0009](0009-isa-agnostic-semantic-rules.md) (ISA-agnostic rules), [0010](0010-typed-program-metadata-substrate.md) (program metadata substrate), [0015](0015-single-output-surface.md) (one output surface), [0017](0017-ghidra-is-not-an-oracle.md) (Ghidra is not an oracle), [0021](0021-dir-is-a-verification-tool.md) (`verify`), [`LOADER_FORMAT_COVERAGE.md`](../architecture/LOADER_FORMAT_COVERAGE.md) (the open row this ADR closes)

## Title

Constant-pool references are typed program facts supplied by the loader; the lifter keeps `CPOOLREF`, and consumers resolve it through one contract.

## Context

The JVM and Dalvik SLEIGH specifications do not encode what an instruction refers to. They emit the p-code operation `CPOOLREF` (`PcodeOpcode::CPoolRef`, opcode 68) and leave the answer to the host. Measured on `origin/main`:

- **The spec side.** `crates/fission-sleigh/specs/languages/JVM/JVM.slaspec` and `.../Dalvik/*` contain 92 `cpool(...)` uses outside comments (JVM.slaspec 6; Dalvik 86, mostly `Dalvik_Base.sinc` plus the `*_dex.sinc` / `iput_iget` includes). Every one has the form `out = cpool(ref, token, TAG)`, where `TAG` is a `$(CPOOL_*)` macro that expands to a 4-byte constant. `ref` is either `0:4` (nothing to dispatch on) or a value already computed (an object register, or another `cpool` as in `cpool(cpool(0:4, 0:4, SUPER), idx, METHOD)`); `token` is the pool index from the instruction.
- **The tag namespace is per language, not shared.** JVM numbers `ANEWARRAY=0, CHECKCAST=1, GETFIELD=2, GETSTATIC=3, LDC=4, LDC2_W=5, INSTANCEOF=6, INVOKEDYNAMIC=7, INVOKEINTERFACE=8, INVOKESPECIAL=9, INVOKESTATIC=10, INVOKEVIRTUAL=11, MULTIANEWARRAY=12, NEW=13, NEWARRAY=14, PUTSTATIC=15, PUTFIELD=16, ARRAYLENGTH=17` (named after the instruction). Dalvik numbers `METHOD=0, FIELD=1, STATIC_FIELD=2, STATIC_METHOD=3, STRING=4, CLASSREF=5, ARRAYLENGTH=6, SUPER=7, INSTANCEOF=8` (named after the kind of entry). Tag `0` means `ANEWARRAY` in one language and `METHOD` in the other. The macros are expanded by `fission-slacomp`; the compiled `.sla` carries only the numbers, so nothing downstream can recover the meaning from the lifted p-code alone.
- **The lifter passes the operation through.** `CompiledOpTplOpcode::CPoolRef` maps to `PcodeOpcode::CPoolRef` (`crates/fission-sleigh/src/runtime/spine/compiled_table/template_eval.rs`). `fission-pcode-ir` only constrains its shape (required output, at least one input, `types.rs` `CPoolRef | New`).
- **The loaders know the answer but only as text.** `java_class.rs` and `dex.rs` map the code and, for each instruction that carries a pool index, store the referenced entry rendered as a string in `relocation_symbols` at the instruction's address (`java_class.rs` ~l.420, `dex.rs` ~l.397). `fission-analysis-db` ingests that map as a symbol (`loader_facts.rs`). The entry's kind, owner class, name and descriptor are not kept apart, and the tag the spec used is not recorded.
- **The emulator has no answer.** `crates/fission-emulator/src/pcode/eval.rs` (the `CPoolRef` arm) writes `0` to the output, logs a warning and records `unimplemented_opcodes["CPoolRef"]`. A zero is indistinguishable from a null reference in the code that follows.
- **Decompilation is refused, in an open PR.** PR #2477 (not yet on `main` at the SHA above) adds `language_support.rs`: `decompile_with_rust_sleigh_with_facts` refuses `JVM` and `Dalvik` with `nir_unsupported: unsupported architecture for decompilation`, because without it the decompiler printed unrelated stack-slot arithmetic for `Hello.add(a, b) { return a + b; }` (`*slot_neg_4 = *(uint *)(0); ...; return return_address;` for JVM, `return sp;` for Dalvik). That PR's module comment gives the reasons (no `cpool` resolver; operands on an operand stack or in frame registers with no ABI slot), and `LOADER_FORMAT_COVERAGE.md` lists both as what has to exist before the gate can go: a pool contract (this ADR) and a value model for operand-stack / frame-register machines (not this ADR).
- **Ghidra's host contract is not available to check.** `vendor/` is empty in this checkout, so nothing below depends on how Ghidra's `ConstantPool` is shaped. ADR 0017 would make it a reference in any case, not an oracle.

The question this ADR answers: *what is the contract between the p-code `cpool` operation and the program facts, so that emulator, call-target naming and the future decompiler path agree, without each inventing a private pool table?*

## Decision

1. **The lifter keeps `CPOOLREF` as it is.** No spec rewrite, no p-code substitution in the lifter or in `fission-pcode-ir`. Resolution is a consumer-side lookup over program facts. (ISA-agnostic per ADR 0009: no per-language branch in a pass; the per-language part is one table, item 3.)

2. **The pool is a typed program fact, owned by `fission-analysis-db`.** Loaders keep owning the byte parsing and extend what they emit; `fission-analysis-db` canonicalizes it into a read-only table, next to symbols and relocations, with deterministic IDs and provenance (ADR 0010). No second pool map in the emulator, static analysis or decompiler. A record is:

   ```text
   PoolRecord {
       id:      PoolRecordId,        // dense, deterministic, nonzero
       scope:   PoolScope,           // the unit that owns the pool: one class file or one DEX
       token:   u32,                 // index as the instruction encodes it
       kind:    PoolKind,            // Method | Field | StaticField | StaticMethod | String | Class | ...
       owner:   Option<String>,      // declaring class
       name:    Option<String>,
       type_:   Option<String>,      // descriptor (JVMS 4.3 / DEX proto and type descriptors)
       value:   Option<PoolConstant> // ldc / ldc2_w: Int, Long, Float, Double, String
   }
   ```

   The text that today goes into `relocation_symbols` stays as the display form and is derived from the record; it stops being the only copy.

3. **One host-authored tag table per language maps `(language processor, tag)` to `PoolKind`.** The tag constants live in `.slaspec` macros that the compiled `.sla` erases, so the table cannot be read back from the lift. It lives with the language data (cspec / language tables, ADR 0009) and has a test that parses the `@define CPOOL_*` lines of the spec source and fails when the table and the spec disagree. A tag with no table entry is *unresolved*, never defaulted.

4. **Resolution is a function of constants known at lift time, and says when it cannot answer.** For `out = cpool(ref, token, tag)`:
   - `tag` and `token` constant, `ref` constant `0` (static field, static method, string, class, `new`, `ldc`, `anewarray`): resolvable. The result is the `PoolRecord`.
   - `ref` is a runtime value (virtual / interface method, instance field, `ARRAYLENGTH`, `INSTANCEOF`, `CHECKCAST`): the *declared* entry is resolvable (the record for `token`); the operation's *value* (the dispatch target, the length, the test) is not a pool fact. A consumer must treat it as runtime-dependent, not substitute the declared target for the dispatch target.
   - `token` not constant, `tag` not in the table, or no record in the scope: unresolved, reported as such.

5. **The value of `out` is an opaque handle, never a guess.** Where a consumer needs a number (the emulator), the handle is the record's nonzero `PoolRecordId`; hosts that need the record look it up by handle. It is not an address, not a vtable slot, and not `0`. The emulator's present `write 0` is replaced; until it is, the existing `unimplemented_opcodes["CPoolRef"]` report stays so a run that passed through the stub says so. Unresolved lookups keep that report and still write no fabricated value.

6. **The JVM/Dalvik decompile gate stays.** This contract provides names and kinds. It does not give the decompiler a model of the operand stack (JVM) or the frame registers with their `registerA4`-style windows (Dalvik), which is the other removal condition of the gate. The gate is removed by the PR that adds a value model and shows `verify`-class evidence, not by the PR that lands the pool table.

7. **Evidence.** Pool facts are checked against the toolchains that define the formats: `javap -v` for class files and `dexdump` for DEX (both installed in this environment). They are not checked against Ghidra output (ADR 0017). A loader PR compares the full record list (kind, owner, name, descriptor) with those tools over real fixtures (`java/Hello.class`, `dex/hello_038.dex` and compiler-produced files with overloads, interfaces, `ldc` of each constant type, string-jumbo indices), and carries a negative control: with the new field cleared the comparison test fails for the stated reason.

## Consequences

- **Positive.** One place answers "what does this pool operand mean". Call-target naming, emulation and the later value model read the same typed table. The spec stays unmodified and in step with upstream. The silent `0` goes away once item 5 lands.
- **Accepted drawbacks.** Two language tag tables to maintain by hand (guarded by the spec-parsing test). Declared-versus-dispatch targets stay distinct, so virtual calls remain "call through a runtime receiver" until a value model exists. A container with several pools (`.jar`, APK with several DEX) needs a function-to-scope map; the first implementation covers the loaders that exist, one class file or one DEX per loaded program, and refuses ambiguous scope rather than picking one.
- **Not decided here.** The operand-stack / frame-register value model; the gate's removal; the `invoke*` operand ordering of the DEX disassembly (method index printed first, pre-existing); invokedynamic / bootstrap-method resolution (JVM tag 7 has a table entry but no record shape yet).

## Implementation phases (each its own PR, none started)

1. Loader: emit typed pool records (kind, token, owner, name, descriptor, constant) next to the current text; fixture comparison against `javap -v` / `dexdump`; negative control.
2. Language tag tables plus the spec-drift test (item 3).
3. `fission-analysis-db`: `PoolRecord` table, IDs, provenance, snapshot ordering test.
4. Emulator: handle-returning `CPoolRef` with the unresolved path kept; consumer lookup helper shared with static analysis.
5. Value model and gate removal, separately proposed: [ADR 0031](0031-stack-and-frame-value-model-for-bytecode-languages.md).

## Owner decisions (2026-12-16)

- **Home of the record:** `fission-analysis-db`, as written. The loader-owned `PoolScope` stays a field of the record, not a separate crate boundary.
- **Emulator handle:** a nonzero deterministic `PoolRecordId` is an acceptable handle for a pool-resolved `out`. A `ref` the tables cannot resolve still leaves `out` unwritten and is counted as unimplemented.
