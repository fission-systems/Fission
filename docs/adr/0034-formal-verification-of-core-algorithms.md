# ADR 0034 — Verify core algorithms against versioned Lean specifications

**Status** Proposed (FVI-01, design only)

**Last verified** 2026-12-18 against `b6843e90fdad26cab3f60ecd0ba6fb2601fbe9b2`

## Context

[Issue 1348](https://github.com/fission-systems/Fission/issues/1348) provides
a way to freeze an equality between two lifted P-code expressions.
[Issue 1349](https://github.com/fission-systems/Fission/issues/1349) covers
comparison and independent replay. Even if every generated equality passed
for every assignment to its inputs, an ungenerated match of the optimizer
could still be wrong. Neither exercise checks the word simplifier used by
`fission-solver`. A wrong simplification can affect an UNSAT answer on which
Verify relies.

We need to ask separately whether a rule is valid for every match, whether
a whole pass preserves observations, and whether the shipped Rust realizes
that pass. Each question needs its own evidence.

## Decision

1. Keep production semantics and execution with their Rust owners.
   Following [ADR 0032](0032-repository-layout-and-ownership-boundaries.md),
   evolve the existing `formal/` Lake project in the same repository.
   Specify the domain, exceptions, observations and theorem before changing
   a verified rule. Review the statement independently of its proof.
   Rust builds, CLI, MCP, WASM and SDK distribution must continue to work
   without Lean, a checker binary, an external SMT binding or a service.
2. Start with the word simplifier. Prove local preservation, then compose
   it over typed DAGs, including abstract facts, sharing and fallback.
   Require a separate Rust comparison for each supported rule. Reserve
   implementation claims for refinement evidence. Use the
   [verification policy and milestones](../architecture/FORMAL_VERIFICATION.md)
   for the exact acceptance criteria.
3. Share mathematical primitives where the meanings agree. Keep P-code,
   solver and execution contracts distinct. Preserve `import FissionFormal`,
   `Fission.PCode` and existing generated challenges. Migrate any semantic
   change separately with a version bump, correspondence results and fresh
   proof evidence. Keep new solver dependencies out of the P-code challenge
   import closure.
4. Keep artifact certificates and algorithm theorems separately identifiable.
   Reuse the strict axiom policy, statement comparison and replay contract
   of [ADR 0023](0023-independent-proof-replay-shares-its-statement.md).
   A generated equality checker alone cannot check an arbitrary theorem
   about a pass. Require explicit support and a frozen declaration for each
   new theorem shape. Record unavailability until supported.
5. Use one registry of scoped targets and the existing xtask and CI
   infrastructure. Begin with visible, non-required checks. Promote them
   only after measurement and an explicit gate decision. Preserve
   [ADR 0021](0021-dir-is-a-verification-tool.md) and the
   [release gates](../CI_RELEASE_GATES.md). No change to Verify verdicts,
   user-facing output, merge requirements or release eligibility here.

## Consequences

Keeping proof and implementation changes reviewable together costs CI time
and ongoing maintenance when semantics change. Comparing Rust and Lean can
expose disagreement yet leave a shared mistake undetected. Independent
kernels still trust the same statement. Record those limits per target.

Counting corpus rows or Lean declarations would be cheaper but could hide
an entire unmodeled branch. A second runtime would introduce a deployment
dependency and two execution owners. Instead, each PR must identify the
precise guarantee gained, the remaining assumptions and a way to falsify
the proposed correspondence. Existing proof experiments continue unchanged.
