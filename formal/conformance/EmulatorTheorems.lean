import Tests

/-! Print the live statements behind `pcode_claims.json` and `replay_claims.json` under the strict axiom profile. -/

open Lean

run_cmd auditNamespace `Fission.PCode.Execution
run_cmd auditNamespace `Fission.PCode.Symbolic
run_cmd auditNamespace `Fission.Replay

run_cmd do
  let env ← getEnv
  let some names ← IO.getEnv "FVI_THEOREMS" | throwError "missing theorem list"
  for key in names.splitOn " " do
    let n := key.toName
    unless [`Fission.PCode.Execution, `Fission.PCode.Symbolic, `Fission.Replay].any (·.isPrefixOf n) do
      throwError "unaudited namespace {n}"
    let some info := env.find? n | throwError "missing theorem {n}"
    unless info.isTheorem do throwError "expected theorem {n}"
    IO.println ("FVI " ++ (toJson [key, toString info.type]).compress)
