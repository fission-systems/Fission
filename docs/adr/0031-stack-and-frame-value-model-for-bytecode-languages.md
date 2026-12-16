# ADR 0031: Value model for operand-stack and frame-register bytecode (JVM, Dalvik)

**Status:** Proposed
**Last verified:** 2026-12-16, on the branch of [ADR 0030](0030-constant-pool-resolution-contract.md) (`a69bfe576`) with PR #2513 / #2519 / #2549 / #2552 as the pool facts it builds on. The gate is PR #2477 and is not on `main`.
**Related:** [0030](0030-constant-pool-resolution-contract.md) (pool contract; this is its phase 5), [0009](0009-isa-agnostic-semantic-rules.md) (ISA-agnostic rules), [0003](0003-fail-closed-loader-policy.md) (fail closed), [0006](0006-decompiler-quality-change-gate.md) (change gate), [0015](0015-single-output-surface.md), [0017](0017-ghidra-is-not-an-oracle.md), [0018](0018-decbench-is-not-a-correctness-oracle.md), [0019](0019-freshbench-is-the-benchmark.md) and [0021](0021-dir-is-a-verification-tool.md) (`verify` decides)

## Title

JVM and Dalvik decompilation needs three things the pool table does not give: the effect of the *injected* operations, a model of the operand stack and frame registers as named values, and an ABI. This ADR measures where the first wrong fact appears today, assigns each to an owner, and fixes the order and the evidence needed to remove the decompile gate.

## Context: what the output is today (measured)

Built from this branch (`target/debug/fission_cli`), fixtures `crates/fission-loader/tests/fixtures/{java,dex}`, source in `Hello.java`. No gate is applied (the gate is #2477); this is what the decompiler prints when asked.

**JVM `Hello.add` (`static int add(int a, int b) { return a + b; }`, 4 instructions).**

```text
raw p-code (excerpt): the operands live in the "localVariableArray" space (6), the stack in
"ram" (3) addressed through SP (space 4, off 0x8); the result goes to return_value (off 0x4)
and `Return` reads return_address (off 0x14):
  Load v(2,0x14d00) <- const(3), v(4,0x8)        ; pop
  ...
  Load v(4,0x4,4)  <- const(3), v(4,0x8)         ; ireturn: pop(return_value)
  Return - <- v(4,0x14,4)                        ; return [return_address]

decompiled:
  uint fission_symbol_Hello_x2E_add(void) {
      uint return_address;
      int * slot_neg_4 = (uint *)((uint8_t *)(sp) - 4);
      int * slot_neg_8 = (uint *)((uint8_t *)(sp) - 8);
      *slot_neg_4 = *(uint *)(0);
      *slot_neg_8 = *(uint *)(4);
      *slot_neg_4 = *slot_neg_4 + *slot_neg_8;
      return return_address;
  }
```

**JVM `Hello.loop`** (`s += add(i, 2)` in a counted loop). The `invokestatic` is `CallOther(invokestaticCallOther, #7)`. The decompiled loop has **no call at all**; it prints `*(int *)(sp) = *(uint *)(sp) << 1;` where the source adds `add(i, 2)` to `s`, returns `return_address`, and reads parameters as `*(uint *)(0)`. That output is wrong, not just ugly: an operation with side effects and a result was dropped without a report.

**Dalvik `Hello.add`** (`add-int/2addr; return`): the frame registers are in the register space (`v0 = 0x1000`, `v1 = 0x1004`), `return` copies `v0` to `0x8` and `Return` reads offset `0`. Decompiled body: `uint sp; return sp;`. The addition is gone.

Counts on the three fixtures (every function with a body, `raw-pcode`): JVM `Hello.class` 4 functions, 10 `CallOther` and 1 `CPoolRef`; `Sw.class` 6 functions, 9 `CallOther` and 1 `CPoolRef`; DEX `hello_038.dex` 10 functions, 0 `CallOther` and 18 `CPoolRef`. JVM.slaspec has 13 `...CallOther(` uses (`getStatic/getField/putStatic/putField/ldc/ldc_w/ldc2_w/invoke{dynamic,interface,special,static,virtual}/multianewarray`), each of which Ghidra expands with Java code (`PcodeInjectLibraryJava`, named in `JVM.pspec`/`JVM.cspec`) that is not part of this repository and that `vendor/` does not provide.

## Owner proof: the first wrong fact, per symptom

| # | Symptom | First wrong fact | Owner |
|---|---|---|---|
| 1 | The call in `loop` vanishes | `CallOther` of an *injection* op is treated as an opaque user op with no inputs/outputs; its stack effect (pop the arguments, push the result) is not in the p-code at all, because Ghidra supplies it at analysis time from the pool entry's descriptor | lift-time injection (new), consuming the ADR 0030 pool records |
| 2 | Parameters print as `*(uint *)(0)`, locals as `*(uint *)(4)` | the `localVariableArray` and `parameterSpace` address spaces are folded into ordinary memory at a constant address, so no variable identity exists | stack/frame canonicalization (new), before NIR |
| 3 | `return return_address;` / `return sp;` | there is no JVM/Dalvik return-value or parameter model: `JVM.cspec` names `cat2_return_value` and a `parameterSpace` prototype, `fission-cspec` has no JVM or Dalvik entry, so the `Return` varnode (the return address) is taken as the value | `fission-cspec` (ADR 0009: CC tables, not a pass) |
| 4 | Dalvik `add-int/2addr` disappears | frame registers `v0..vN` are plain register-space varnodes with no declared role, so nothing proves the write live; the only read is through the return-value register whose definition the ABI does not name | same as 3, plus the frame-register window model (below) |
| 5 | `slot_neg_4`/`slot_neg_8` aliases that print `*a = *a + *b` | the operand stack is a memory region addressed by `SP`; the stack-slot promotion that works for x86 does not recognize the JVM stack space/`SP`, so pushes and pops stay memory operations whose aliasing the optimizer must then prove | stack/frame canonicalization |

Everything is a model gap in what the decompiler is told about the language, not a printer or structuring defect; nothing here is fixed in the CLI or the printer (AGENTS.md rule 1).

## Decision

1. **Injection is a consumer-side expansion over pool facts, in one place.** A per-language *injection table* (ADR 0009: data, not branches) maps each injection user op to a typed expansion: which pool tag it asks (ADR 0030 item 3), what it pops (from the entry descriptor: `(II)I` pops two words and pushes one; `J`/`D` are two words), what it pushes, and whether it is a call (`invoke*`), a field access (`get/put*`), or a constant (`ldc*`). The expansion happens where the lifted block is assembled (`fission-decompiler`'s Rust-Sleigh bridge), before NIR, so NIR sees ordinary typed ops. The expansion reads `LoadedBinary::pool_records` through `fission_cspec::cpool_tags::resolve_cpool` (#2552), the same lookup the emulator uses. An unresolvable entry, or a descriptor it cannot parse, **fails the function closed** with a named reason (ADR 0003), never "keep as opaque": dropping the op is the symptom-1 defect.

2. **The operand stack and frame registers become named values before NIR, by a static depth fact, not by memory modeling.**
   - *JVM.* The operand stack depth at every instruction is a function of the instruction and its predecessors, and a verified class has the same depth along every path into a join (JVMS 4.10). So a forward walk from depth 0 assigns each stack access a fixed slot index; a join with disagreeing depths means the method is not verified and the function is refused. Each slot becomes a virtual register `stk<k>` (and `stk<k>`/`stk<k+1>` for a two-word value); `localVariableArray` word `n` becomes `loc<n>`, with the first words being the parameters in descriptor order (a non-static method's word 0 is `this`).
   - *Dalvik.* The frame registers are already addressed by constant offsets (`0x1000 + 4*n`). The same canonicalization names them `v<n>`; a register pair (`vN, vN+1`, the 4-bit and 8-bit windows of `registerA4`...) is a wide value. Parameters are the highest `ins_size` registers of the frame, a loader fact the DEX loader must publish (it does not today).
   - Both are an `fission-midend-prehir`-level rewrite, the layer that already owns "make memory-shaped state into values". The rewrite is written once over "address space with statically known slot index" and reads language-specific space ids from the language spec, not from a branch on the processor (ADR 0009).

3. **The ABI is a cspec entry, not a pass.** `fission-cspec` gets a JVM and a Dalvik entry: parameters from the canonical locals / frame registers in descriptor order, the return value from `return_value` / `cat2_return_value` (JVM) and the Dalvik return register, the stack pointer as `SP`. `Return`'s varnode stops being read as the value.

4. **Dispatch stays what ADR 0030 item 4 says.** An `invokevirtual`/`invokeinterface` prints as a call through the receiver with the *declared* method name, not the dispatch target. A field access prints the declared owner/name/descriptor. No type hierarchy is assumed.

5. **The gate stays until the evidence below exists.** It is removed by a PR that shows items 1 to 3 working on real rows and shows `verify`-class equivalence on them, not by this ADR and not by the PRs that add the pieces. Each piece may land behind the gate first: with the gate still refusing JVM/Dalvik, those PRs change no output of any shipped path, which is what lets them land without a measured *quality* claim.

## Evidence required to remove the gate

The project rule is that execution by Fission's emulator is the correctness oracle (ADR 0018, 0019, 0021). Today there is none for these languages:

- `ArchInfo::from_language_id` rejects `JVM:*` and `Dalvik:*` (`Unsupported Sleigh Language ID: JVM:BE:32:default`, measured in #2552's work), so `verify` cannot run on a class or DEX file, and the emulator cannot execute the lifted p-code of a method whose invokes are `CallOther`.
- Therefore the first step toward gate removal is **not** a decompiler change: it is giving the emulator a JVM/Dalvik machine description and the expansion of item 1 (so an `invokestatic` of a fixture's own method runs). Without that, "equivalent" is not measurable, and an output that looks right would be exactly the unchecked claim AGENTS.md forbids.
- What can be checked now, mechanically and labeled as such: the expansion's pops/pushes against `javap -c`'s stack effect and `dexdump`'s register operands; the parameter/local count against the descriptor; the depth walk against `javap -v`'s `stack=` and `locals=`. These are mechanical evidence.
- Gate removal needs, per language: equivalent results on the fixtures with their source known (`Hello.java`, `Sw.java`, and a DEX built from the same source) over every run the emulator can drive, reported as checked runs next to the verdict (an "equivalent" on 2 of 64 runs is thin); a negative control (a deliberately wrong expansion makes `verify` report `diverged`); and a FreshBench-independent corpus of compiler-produced classes the loader already reads (the 1,430 JDK 21 classes and the DEX corpus used to validate the loaders), reported as "decompiled / refused with reason / crashed", where "crashed" must be zero.

## Phases (each its own PR; none started)

1. **Emulator machine description for JVM and Dalvik** (`ArchInfo`, SP, register-space ids). Enables `verify`. Evidence: the existing `cpool_handle` tests extended to a lifted `Hello.add` actually executing.
2. **Injection table and expansion** (item 1), behind the gate. Evidence: stack effect vs `javap -c` over the fixtures; negative control per injection kind.
3. **Stack/frame canonicalization** (item 2). Evidence: depth walk vs `javap -v` `stack=`/`locals=`; a refused-with-reason test for a hand-corrupted class (join depth mismatch).
4. **JVM/Dalvik cspec entries** (item 3) and the DEX loader's `ins_size` fact.
5. **Gate removal**, with the evidence block above.

## Consequences

- **Positive.** Each wrong fact has one owner and one place to fix; the pool contract is reused unchanged (one `resolve_cpool`); the ordering makes `verify` available before any quality claim is made.
- **Accepted drawbacks.** Phase 1 is emulator plumbing, not decompiler work. Fail-closed expansion refuses functions with an unparseable descriptor or an unverified stack instead of printing something plausible. Virtual calls remain "through the receiver" until a type model exists.
- **Not decided here.** `invokedynamic`/bootstrap methods and `multianewarray` (no expansion shape yet; refused with a reason in phase 2); exception tables and `athrow`/`monitorenter` (a structuring question, to be measured on rows); `tableswitch`/`lookupswitch` (the spec's `switchAssist` jump assist; the loader already maps the code, the decompiler's use of it is separate); Kotlin/Scala-specific shapes; `.jar`/APK containers with several pools (scope is ADR 0030's open question).

## Open questions for the owner

- Phase 1 first (emulator support, enables measurement) or phase 2 first (visible change behind the gate)? This ADR recommends phase 1.
- Is "refuse the function with a named reason" the right outcome for an expansion that cannot be completed, or should the function decompile with the unexpanded op shown as an explicit unknown call?
- Is the Dalvik `ins_size` fact (parameters = the last `ins_size` frame registers) published by the loader (`fission-loader`, ADR 0010 facts) or derived in the DEX code-item parser of the decompiler bridge?
