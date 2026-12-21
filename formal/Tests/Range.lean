import FissionFormal.Solver.RangeAnalysis

namespace Tests.Range
open Fission.Solver.Word Fission.Solver.Word.Range

private def ends {w} (r : Range w) (l h : BitVec w) :=
  match r with
  | .interval a b => l ≤ h && a == l && b == h
  | .wrapped a b => h < l && a == l && b == h
  | _ => false

#guard (pieces (.empty : Range 1)).isEmpty
#guard (pieces (.full : Range 1)).length == 1
-- A larger input can move the largest gap. Inclusion of concrete
-- operands does not imply monotonicity of the chosen covering arc.
#guard ends (union (.interval 0#4 1) (point 8)) 0 8
#guard ends (union (point 0#4) (point 8)) 8 0
#guard ends (add (.interval 13#4 15) (point 2)) 15 1
#guard ends (sub (.interval 0#4 2) (point 1)) 15 1
#guard ends (mul (.interval 7#4 9) (point 2)) 14 2
#guard (mul (point (BitVec.allOnes 64)) (point (BitVec.allOnes 64))).singleton == some 1
#guard (add (point (BitVec.allOnes 64)) (point 1)).singleton == some 0
#guard (sub (point 0#32) (point 1)).singleton == some (BitVec.allOnes 32)
#guard match span 4 (-8) 7 with | .full => true | _ => false
#guard ends (extend 8 (.wrapped 14#4 1)) 0 15
#guard ends (extract (.interval 7#4 9) 1 2) 3 0
#guard ends (concat (point 1#1) (.interval 1#3 5)) 9 13

private def wrap : Range 4 := .wrapped 14 1
#guard wrap.signed.lo == -2 && wrap.signed.hi == 1
#guard wrap.unsigned.lo == 0 && wrap.unsigned.hi == 15
#guard (signed (.full : Range 1)).lo == -1
#guard (Range.compare .slt wrap (point 2)).singleton == some 1
#guard (Range.compare .ult wrap (point 2)).singleton.isNone
#guard (Range.compare .neq wrap (point 3)).singleton == some 1
#guard (ashr (.interval 8#4 10) 4).singleton == some 15
#guard ends (ashr wrap 1) 15 0
#guard (lshr wrap 4).singleton == some 0
#guard (shift shl (point 0#4) .full).singleton == some 0
#guard (shl wrap 5).singleton == some 0

private def splitRange : Product 4 := ⟨⟨4,3⟩, .wrapped 10 5⟩
#guard (splitRange.range.intersect (fromBits splitRange.bits)).isNone
#guard ends splitRange.reduce.range 10 5
#guard ends (Product.reduce (⟨⟨240,0⟩, .full⟩ : Product 8)).range 0 15
#guard (toBits (.interval 250#8 255)).ones == 248
#guard (toBits (.interval 2#4 6)).zeros == 8

#guard ((Product.analysis true).range (.var (w := 0) 0)).isNone
#guard ((Product.analysis true).range (.var (w := 65) 0)).isNone
#guard ((Product.analysis false).known (.var (w := 4) 0)).isNone
private def branch : Expr 4 := .mux (.var 0) (.lit 14#4) (.lit 1#4)
#guard pass (Product.analysis false) (.cmp .slt branch (.lit 2)) == .lit 1
#guard pass (Product.analysis true) (.cmp .eq branch (.lit 5)) == .lit 0
#guard pass (Product.analysis false) (.mixed .ult (.var (w := 1) 0) (.lit 2#4)) == .lit 1

end Tests.Range
