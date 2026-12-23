import FissionFormal.Solver.Rewrite

open Fission.Foundation Fission.Solver

private def varNode (w : Nat) : Node := ⟨true, some w, none⟩
private def lit (w : Nat) (x : Raw) : Node := ⟨true, some w, some (w, x)⟩
private def pair (a b : Node) : Dag := fun i => if i = 0 then a else b
private def run (op : Op) (a b : Node) := localRewrite (pair a b) op 0 1

-- Non-vacuity and priority. The masked 8-bit zero has a nonzero host payload.
#guard run .add (lit 8 0x1ff) (lit 8 1) == some (.addFold, .const 8 0)
#guard run .add (lit 8 0x100) (varNode 8) == some (.addZeroLeft, .existing 1)
#guard run .add (varNode 8) (lit 8 0x100) == some (.addZeroRight, .existing 0)
#guard run .sub (lit 32 0) (lit 32 1) == some (.subFold, .const 32 0xffffffff)
#guard run .sub (varNode 1) (lit 1 2) == some (.subZeroRight, .existing 0)
#guard localRewrite (fun _ => varNode 64) .sub 3 3 == some (.subSelf, .const 64 0)
#guard run .xor (lit 8 0x1a5) (lit 8 0x0f) == some (.xorFold, .const 8 0xaa)
#guard run .xor (lit 1 0) (varNode 1) == some (.xorZeroLeft, .existing 1)
#guard run .xor (varNode 64) (lit 64 0) == some (.xorZeroRight, .existing 0)
#guard localRewrite (fun _ => varNode 1) .xor 2 2 == some (.xorSelf, .const 1 0)
#guard run .add (lit 64 0xffffffffffffffff) (lit 64 1) == some (.addFold, .const 64 0)
#guard run .add (lit 1 0) (lit 1 1) == some (.addFold, .const 1 1)
#guard localRewrite (fun _ => lit 1 0) .sub 0 0 == some (.subFold, .const 1 0)
#guard localRewrite (fun _ => lit 8 7) .xor 0 0 == some (.xorFold, .const 8 0)

-- Different IDs, unequal widths, invalid widths, wrong sort, impurity,
-- mismatched literal size and near-zero are all observable misses.
#guard (run .sub (varNode 8) (varNode 8)).isNone
#guard (run .xor (varNode 8) (varNode 8)).isNone
#guard (run .add (varNode 32) (lit 64 0)).isNone
#guard (run .sub (lit 0 0) (lit 0 0)).isNone
#guard (run .xor (lit 65 7) (lit 65 7)).isNone
#guard (run .add ⟨true, none, none⟩ (lit 8 0)).isNone
#guard (run .xor (lit 8 0) ⟨false, some 8, none⟩).isNone
#guard (run .sub (varNode 8) ⟨true, some 8, some (16, 0)⟩).isNone
#guard (run .add (varNode 8) (lit 8 0x101)).isNone
