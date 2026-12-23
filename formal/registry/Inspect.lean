import Tests

open Lean

-- Recheck the strict profile even on a warm Lake build.
run_cmd auditNamespace `Fission.Foundation
run_cmd auditNamespace `Fission.Solver
run_cmd auditNamespace `Fission.PCode.Execution
run_cmd auditNamespace `Fission.PCode.Symbolic
run_cmd auditNamespace `Fission.Replay

run_cmd do
  let env ← getEnv
  let some names ← IO.getEnv "FVI_THEOREMS" | throwError "missing theorem list"
  for key in names.splitOn " " do
    let n := key.toName
    unless (`Fission.Solver).isPrefixOf n do throwError "unaudited namespace {n}"
    let some info := env.find? n | throwError "missing theorem {n}"
    unless info.isTheorem do throwError "expected theorem {n}"
    let some idx := env.getModuleIdxFor? n | throwError "missing module for {n}"
    let mod := env.header.moduleNames[idx.toNat]!
    IO.println ("FVI " ++ (toJson [key, toString mod, toString info.type]).compress)
