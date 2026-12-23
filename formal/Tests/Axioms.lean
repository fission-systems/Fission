import Lean.Util.CollectAxioms
import Lean.Elab.Command

open Lean

/-- Check imported declarations against the strict fission-dir profile.
Run from a separate module after importing the complete target. -/
def auditNamespace (ns : Name) : Elab.Command.CommandElabM Unit := do
  let env ← getEnv
  let mut count : Nat := 0
  for (name, info) in env.constants do
    unless ns.isPrefixOf name do continue
    if let .axiomInfo _ := info then
      throwError "unexpected axiom declaration {name}"
    unless info.isTheorem do continue
    for dep in ← collectAxioms name do
      unless #[`propext, `Quot.sound, `Classical.choice].contains dep do
        throwError "{name} depends on unauthorized axiom {dep}"
    count := count + 1
  if count == 0 then throwError "no theorems found under {ns}"
  logInfo m!"audited axiom dependencies of {count} theorems under {ns}"
