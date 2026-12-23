import Tests.Axioms
import Tests.PCodeExecution
import Tests.PCodeObserve
import Tests.PCodeFlow
import Tests.PCodeSymbolic
import Tests.Replay
import Tests.Foundation
import Tests.Solver
import Tests.Structural
import Tests.KnownBits
import Tests.DAGCache
import Tests.Range
import Tests.Equations
import Tests.Circuit
import Tests.CircuitObserve

run_cmd auditNamespace `Fission.Foundation
run_cmd auditNamespace `Fission.Solver
run_cmd auditNamespace `Fission.PCode.Execution
run_cmd auditNamespace `Fission.PCode.Symbolic
run_cmd auditNamespace `Fission.Replay
