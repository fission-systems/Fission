# `formal/`: Lean semantics for Verify's proof obligations

Research prototype for #1348. Nothing in the product builds or reads this
directory; ordinary `cargo` builds and the CLI do not need Lean.

- `FissionFormal/PCode.lean` gives a meaning to each node of `BitExpr`
  (`crates/fission-dir/src/formal/expr.rs`), the fixed-width integer
  expressions `formal::lift` builds from straight-line P-code. It is written
  to agree with `fission-emulator`'s P-code interpreter, the oracle ADR 0021
  names; the agreement is tested on random programs over every lifted
  opcode, not proved. The prototype does not use `fission-dir`'s retired
  `product`/`native` code (ADR 0021).
- `crates/fission-dir/src/formal.rs` states a claim about two such
  expressions as a Lean *challenge* and checks a proof of it with
  `lake comparator`.

Design, trust boundary and measurements:
[`docs/proposals/2026-12-02-lean-proof-obligations-m0.md`](../docs/proposals/2026-12-02-lean-proof-obligations-m0.md).

## Toolchain

The toolchain is pinned in `lean-toolchain` (`leanprover/lean4:v4.36.0`).
Checking also needs `bwrap` (bubblewrap) and GNU `timeout`; comparator
builds the untrusted proof inside a bubblewrap sandbox.

```bash
curl -sSf https://raw.githubusercontent.com/leanprover/elan/master/elan-init.sh | sh -s -- -y --default-toolchain none
```

```bash
cd formal && ~/.elan/bin/lake build
```

Where `release.lean-lang.org` is unreachable, download
`lean-4.36.0-linux.tar.zst` from the GitHub release `v4.36.0` of
`leanprover/lean4`, unpack it, and register it with
`elan toolchain link leanprover/lean4:v4.36.0 <unpacked dir>`.

## Tests

The Lean-backed tests are `#[ignore]`d so that a machine without Lean is
unaffected. Run them explicitly; `FISSION_LAKE` selects a `lake` other than
`~/.elan/bin/lake`.

```bash
cargo test -p fission-dir --lib formal:: -- --include-ignored --nocapture
```

`optimizer_rewrites_through_the_checker` checks every rewrite of the corpus
(1,642, about thirty minutes on four cores); `FISSION_FORMAL_LIMIT=50` checks
an even sample instead.
`FISSION_FORMAL_ONLY='IntAnd<1>'` restricts it to one opcode and operand size.

### Independent replay (#1349)

`formal::replay` re-checks an accepted proof with the other kernels the
toolchain bundles (`leanchecker-paranoid`, lean4lean, nanoda, con-leche,
con-ron). The profiles are `lean`, `independent` (Lean + nanoda) and
`paranoid` (all six); a verdict is established only when every required
kernel accepts. See ADR 0023 and
`docs/proposals/2026-12-03-lean-independent-replay.md`.

```bash
cargo test -p fission-dir --lib formal::replay:: -- --include-ignored --nocapture
```

`replay_costs_on_the_optimizer_corpus` replays an even sample of 24
rewrites under each profile (about fifteen minutes); the other two Lean
tests take a few minutes.
