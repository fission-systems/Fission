# FSL M0: a minimal typed calculus and its projection to p-code

**Status:** research result for #1235 · **Date:** 2026-12-02 ·
**Builds on:** [FSL and FIR](2026-08-19-fsl-modern-isa-spec.md)

The FSL/FIR proposal sketches a spec language and the semantics it lowers
to. This document turns the smallest useful part of it into rules that can be
checked: a grammar, decidable typing, an executable semantics, and a
projection to existing p-code that either says exactly what the spec says or
refuses. The executable form is `crates/fission-sleigh/src/fsl_m0/`. Nothing
reads FSL in the product: p-code stays the canonical substrate
([ADR 0002](../adr/0002-fission-pcode-canonical-semantics.md)), and the
self-hosted SLEIGH compiler (#1199) neither uses nor depends on this work.

## 1. Scope of M0

In: fixed-width bitvector values (1 to 64 bits); registers and byte-ordered
slices of them; ops with typed operands, a direction per operand, and one
optional width parameter over a finite set; `let`, assignment, `undefined`,
conditional faults; a byte-level encoding table for decoding.

Out, and rejected if written: memory, control flow inside semantics (`if`,
loops, `goto`), calls, floating point, more than one width parameter,
sub-byte encoding fields, macros or shared sub-definitions, metatypes,
effect contracts, scopes, confidence and partial definitions.

## 2. Grammar

```ebnf
spec      = "isa" NAME "endian" ("little" | "big") ";" item* ;
item      = register | alias | op | encoding ;
register  = "register" NAME ":" "bits" "<" INT ">" "@" INT ";" ;
alias     = "alias" NAME "=" NAME "[" INT ":" INT "]" ["zero_extend"] ";" ;
op        = "op" NAME ["<" NAME ":" INT ("|" INT)* ">"]
            "(" [operand ("," operand)*] ")" "{" stmt* "}" ;
operand   = NAME ":" ("in" | "out" | "inout") "bits" "<" width ">" ;
stmt      = "let" NAME "=" expr ";"
          | NAME ":=" expr ";"
          | NAME ":=" "undefined" ";"
          | "fault" STRING "if" expr ";" ;
encoding  = "encoding" (INT | NAME ":" INT)+ "=>" NAME ["<" INT ">"]
            "(" [NAME ("," NAME)*] ")" ";" ;
width     = watom (("+" | "-") watom)* ;
watom     = INT | NAME | "(" width ")" ;
expr      = concat ;
concat    = or ("++" or)* ;
or        = xor ("|" xor)* ;
xor       = and ("^" and)* ;
and       = cmp ("&" cmp)* ;
cmp       = shift [("==" | "!=" | "<u" | "<s" | "<=u" | "<=s") shift] ;
shift     = add (("<<" | ">>" | ">>s") add)* ;
add       = mul (("+" | "-") mul)* ;
mul       = unary ("*" unary)* ;
unary     = ("~" | "-") unary | postfix ;
postfix   = atom ("[" width ":" width "]")* ;
atom      = INT [":" watom] | NAME | "(" expr ")"
          | ("zext" | "sext" | "trunc") "<" width ">" "(" expr ")"
          | ("carry" | "scarry" | "sborrow") "(" expr "," expr ")" ;
```

`//` starts a comment. `<u`, `<s`, `<=u`, `<=s` and `>>s` are single
tokens. Comparisons do not chain.

## 3. Names

One global namespace holds registers, aliases and ops; a second
declaration of a name is an error at the second. Inside an op, a name
resolves to a `let`, then an operand, then storage. Operands and the width
parameter may not share a name with storage, and `let` may not shadow
anything: every name in an op body has exactly one meaning, so there is no
ambiguity to resolve.

An alias `A = R[hi:lo]` names bits `lo..=hi` of register `R`. Reading it
reads those bits; writing it replaces them and leaves the rest of `R`,
unless it is declared `zero_extend` (which requires `lo = 0`): then a write
replaces all of `R` with the zero-extended value, as x86-64 does for 32-bit
destinations. That one keyword is the whole storage-model vocabulary of M0.

## 4. Static semantics

A width parameter `W: w1 | ... | wn` ranges over a finite set. An op is
well typed when **every instance** `W = wi` is; each instance is checked
separately with `W` a constant. Typing is therefore decidable by
enumeration, needs no constraint solver, and a diagnostic for one instance
names it (`(W = 8)`). Widths are 1 to 64; a width expression is evaluated
in the instance and must land there.

Judgements, for an instance, writing `e : n` for "`e` has width `n`":

| form | rule |
|---|---|
| `k:w` | `k < 2^w`, then `k : w` |
| `k` (unsized) | takes the width `n` its context requires and `k < 2^n`; with no such context it is an error. Contexts: the other operand of a binary op, comparison or builtin; the target of `:=`; the left operand of a shift (for its amount). Never in `let`, a cast, an extraction or a concatenation |
| `a op b`, op in `+ - * & \| ^` | `a : n`, `b : n`, then `n` |
| `a << b`, `a >> b`, `a >>s b` | `a : n`, `b : m` for any `m`, then `n` |
| `a ++ b` | `a : n`, `b : m`, `n + m <= 64`, then `n + m` (`a` is high) |
| `a cmp b` | `a : n`, `b : n`, then `1` |
| `carry/scarry/sborrow(a, b)` | `a : n`, `b : n`, then `1` |
| `~a`, `-a` | `a : n`, then `n` |
| `e[hi:lo]` | `e : n`, `lo <= hi < n`, then `hi - lo + 1` |
| `zext<m>(e)`, `sext<m>(e)` | `e : n`, `n <= m`, then `m` |
| `trunc<m>(e)` | `e : n`, `m <= n`, then `m` |
| `let x = e` | `e : n` with `e` sized; `x : n` after |
| `t := e` | `t` is storage, an `out`/`inout` operand, not a `let` or `in` operand; `e : width(t)` |
| `t := undefined` | as `:=`, with no value |
| `fault "f" if e` | `e : 1` |

Operand directions: an `in` operand is never assigned; an `out` operand is
never read before the first assignment to it and is assigned at least once;
`inout` has neither restriction. A width never changes implicitly: there is
no coercion, and every change is a `zext`, `sext` or `trunc` the author
wrote.

Encodings: the first field is a fixed byte; immediate fields are whole
bytes; each argument is storage of the operand's width or an immediate field
of exactly that width bound to an `in` operand. Two encodings whose fixed
leading bytes prefix one another are ambiguous and rejected, so decoding
never depends on declaration order.

All diagnostics carry a byte span; they are sorted by position and
deduplicated, so the same input gives the same list.

## 5. Dynamic semantics

State: one value per register. An instruction is an instance with each
operand **bound** to storage or (for `in` operands) an immediate.

* Expressions denote bitvectors: arithmetic wraps modulo `2^n`; shifts by
  `n` or more give 0 (`>>s` gives the sign); `carry`, `scarry` and
  `sborrow` are unsigned overflow of `+`, signed overflow of `+` and signed
  overflow of `-`; comparisons give 0 or 1.
* Operands bound to storage are **references**: each use reads the storage
  as it is then. `ADD<32>(EAX, EAX)` reads the updated `EAX` after
  `dst :=`. To use a value from before an update, the spec takes it with
  `let`, which captures the value at that point.
* Statements run in order. `:=` updates storage immediately. Update order
  is therefore part of the meaning, and the tests show it: moving one line
  of T8's `SHL` changes the result for 128 of 256 inputs.
* `fault "f" if e`: when `e` is 1 the instruction ends with outcome
  `Fault(f)`. Writes before it remain; M0 faults are not transactional, so
  a precise-fault ISA checks before it writes (T8's `ADDV` does).
* `t := undefined`: after the instruction `t` holds some unspecified value.
  The evaluator leaves it unchanged and records it; any value is a correct
  implementation.
* Outcome: `Completed` with the final state, or `Fault(f)` with the state
  at the fault.

Decoding is separate from execution: an encoding selects an instance and its
bindings from bytes; execution never sees bytes. M0 has no x86 decoder
(ModRM needs bit fields), and the real-instruction tests bind operands
directly, which this separation is what makes legitimate.

## 6. Projection to p-code

A bound instance projects to p-code ops over register and unique varnodes
when every value can be stored as p-code stores it:

| FSL | p-code |
|---|---|
| width 1 | a byte holding 0 or 1 (p-code's boolean) |
| width `8k` | `k` bytes |
| any other width | **refused** |
| register | register varnode at its declared offset |
| alias | sub-register varnode; must start and end on a byte boundary, else **refused**; offset from `lo` (little-endian) or from `hi` (big-endian) |
| `zero_extend` alias write | `COPY` to the slice, then `INT_ZEXT` into the register |
| `let` | `COPY` into a fresh unique (by value) |
| `+ - *` at width 1 | `INT_XOR`, `INT_XOR`, `INT_AND` (arithmetic mod 2) |
| shift, signed comparison, overflow builtin, concatenation on 1-bit values | **refused** (p-code evaluates them on the whole byte) |
| `e[hi:lo]` | `SUBPIECE` when byte-aligned, else `INT_RIGHT` then `SUBPIECE`; 1-bit results add `INT_AND 1` |
| `sext<m>` of a 1-bit value | `INT_ZEXT` then `INT_2COMP` |
| other operators | the p-code op of the same name |
| `undefined` | nothing (keeping the old value is one allowed value) |
| `fault "f" if e` | `BOOL_NEGATE`, relative `CBRANCH` over a `CALLOTHER` for `f` |

The fault projection needs one contract p-code cannot state: its
`CALLOTHER` does not return. The projection returns the table of fault
names so a consumer can honour that; a consumer that treats it as an
ordinary user op would continue past a fault and compute something else.

### Which proposal features project

| Feature (from the proposal) | Projects? | How, or why not |
|---|---|---|
| Width parameters | yes | monomorphised: one projection per instance |
| Operand direction | yes | checked statically; erased |
| Byte-aligned overlapping storage | yes | sub-register varnodes, `INT_ZEXT` for `zero_extend` |
| Sub-byte storage or aliases | **no** | p-code has no sub-byte varnode; must be refused |
| `undefined` results | yes | as no write, a refinement |
| Faults | only with the no-return contract above | p-code has no fault |
| Metatypes (`f64`, signedness on values) | erasure only if every operator already names its interpretation; M0 has none | erasing a type that selects an operation would change meaning |
| Effect contracts on intrinsics | **no** | `CALLOTHER` carries no contract; ignoring one that says "pure" is harmless, one that says "does not return" is not |
| Scope, confidence, partial (`unknown op`) | **no** | no p-code slot; a consumer cannot see that a definition is inferred or missing, which changes what it may conclude |
| Execution models (SIMT, VLIW) | **no** | outside p-code's one-thread model |

A consumer that ignores a meaning-changing extension is not compatible, so
each "no" is a refusal, not a silent drop.

## 7. Validation

All in `cargo test -p fission-sleigh --lib fsl_m0`:

* **Typing:** 32 ill-typed cases, one per rule, each rejected at an exact
  span with the expected message, including an error that only exists in
  one instance (`x[15:8]` at `W = 8`) and one that only exists in another
  (`zext<W>` into 8 bits at `W = 16`); 5 syntax errors at the offending
  token; well-typed specs instantiate every declared width; diagnostics are
  identical across runs and sorted.
* **Toy ISA T8** (`specs/t8.fsl`, 16 encodings, written for this
  experiment): every instruction on every value of its 16-bit register with
  three flag settings, 3,145,728 runs, decoded by the encoding table and
  executed by the evaluator and by the projection, all equal to a model
  written directly in Rust; 245,760 of those runs fault, at the same point
  in all three. Every undefined first byte decodes as undefined and every
  short instruction as truncated.
* **x86-64 subset** (`specs/x86_alu.fsl`: ADD, SUB, CMP, AND, OR, XOR, NEG,
  INC on the RAX/RCX families at 8, 16, 32 and 64 bits, including the
  same-register forms, with CF, PF, AF, ZF, SF and OF): 2,176,384 runs, the
  8-bit forms exhaustively over both operands, the wider ones on edge values
  and 4,000 random pairs, each with all flags clear and all set, and with
  arbitrary upper register bits. Each run executes the instruction
  **natively** on the test machine, and compares the evaluator, the
  projection and the existing SLEIGH lift (`x86-64.sla`) of the same bytes
  against it. All three agree on every compared storage; AF after AND, OR
  and XOR is excluded because the spec declares it undefined, as the
  architecture manual does.
* **Negative controls:** ten plausible spec mistakes (32-bit writes not
  zero-extending, 8-bit writes zero-extending, CF from the signed test, a
  signed borrow, inverted parity, INC writing CF, AF defined after AND,
  flags reading an operand after the write, NEG's overflow from the wrong
  builtin, the sign from the wrong bit). Each makes both the evaluator and
  the projection disagree with the processor, in 104 to 28,800 runs.
* **Operators:** every operator at every width (`sext`, `>>s`, `>>`, `<<`,
  the four orderings, extraction, and arithmetic on 1-bit values, which
  neither spec uses), on immediates, 69,000 runs: the evaluator and the
  projection both equal formulas written in plain Rust.
* **Mutants:** 29 bugs injected by hand into the checker, evaluator,
  decoder, projection and parser. 22 were caught at once; the other 7
  showed gaps (`zext` narrowing by one bit, an encoding that prefixes
  another, `sext` and `>>s` never exercised, 1-bit arithmetic never
  projected), closed by the two typing cases and the operator test above,
  after which all 29 are caught.
* **Refusals:** a 4-bit register, an unaligned alias, a 4-bit `let`, and
  1-bit signed comparison, shift and overflow test are refused, while the
  evaluator still gives each a meaning.

## 8. Expressiveness and cost

| | FSL M0 | SLEIGH (`ia.sinc`) |
|---|---|---|
| Definitions for the eight mnemonics | 8 ops, 99 non-comment lines | 125 constructors (all addressing forms, sharing flag macros) |
| p-code per instruction, register forms | 43 to 53 ops | 9 to 15 ops |

The two rows do not measure the same thing. The SLEIGH constructors cover
memory and immediate operands M0 cannot express, and share flag logic
through macros M0 does not have. The FSL count includes one parameterised
op per mnemonic where SLEIGH needs one constructor per width and form, which
is the duplication the proposal set out to remove. The projection is about
four times longer because it is literal: parity is eight extractions and a
chain of `XOR` where SLEIGH uses `POPCOUNT`, every `let` is a `COPY`, and
nothing is simplified afterwards. No measured consumer was run on it.

Implementation: 2,790 lines of Rust (as formatted, comments included) for the
parser, checker, evaluator, decoder and projection, and 1,321 lines of tests.

Gaps found while writing the specs, each a candidate for M1 and none
assumed:

* No shared definitions: the six flag lines are repeated in every op.
  SLEIGH's macros are the comparison point.
* No bit fields in encodings, so no ModRM, and no real decoder.
* No memory, so no addressing forms.
* No control flow inside semantics: x86 shifts (flags unchanged when the
  count is 0) and `CMOVcc` are not expressible.
* No population count or parity builtin; parity is spelled out.

## 9. Go / no-go

The experiment is a **go** for continuing to M1 if all of these hold, and
they do on the evidence above:

1. Typing is decidable and its diagnostics are deterministic and located.
2. The evaluator, the projection and an independent oracle agree on a toy
   ISA exhaustively and on a real subset against native execution.
3. The projection refuses, rather than approximates, every case it cannot
   express.
4. Mistakes of the kind a spec author makes are caught by the oracle.

It would be a **no-go** if any of the following held, and should be
re-checked at each milestone:

* the projection needed an approximation to cover a supported construct;
* a construct needed for a real ISA's common instructions could not be
  added without an unbounded type system (so far the finite width set is
  enough);
* the projected p-code, once a consumer (the optimizer or the scalar SSA)
  is run on it, recovered less than the SLEIGH lift of the same
  instruction. **This was not measured in M0** and is the first thing M1
  must measure: the 4x operation count is a reason to expect a cost.

Milestone 1 of the proposal ("re-express one existing `.slaspec` and
produce byte-identical lifting") is deliberately not attempted: M0 compares
semantics, not serialised p-code, and identical bytes would require copying
SLEIGH's choices rather than stating the ISA's.

## Coordination

* #1199 (self-hosted SLEIGH compilation): independent. FSL M0 lives beside
  the SLEIGH runtime, reads nothing from the compiler, and is read by
  nothing.
* #1147 (translation validation): the four-way comparison here is
  differential testing, not translation validation; nothing here proves an
  equivalence.
* #1224 (cross-pass IR invariant checking): nothing here changes an IR
  validator. The projection's output passes `PcodeFunction` shape
  validation like any lift; a projection-specific invariant (no `CALLOTHER`
  for a fault falls through) would belong there if FSL were ever wired in.
