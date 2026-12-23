import FissionFormal.Solver.Precision

namespace Tests.KnownBits
open Fission.Solver.Word Fission.Solver.Word.Bits

private def masks {w} (a : Bits w) (z o : BitVec w) :=
  a.zeros == z && a.ones == o

-- Meet means intersection. A conflict has no common witness.
#guard (refine (exactBits 0#1) (exactBits 1#1)).isNone
#guard (refine (⟨1,2⟩ : Bits 4) ⟨4,8⟩).any (masks · 5 10)
#guard masks (choose (top 1) (exactBits 9#4) (exactBits 11#4)) 4 9
#guard masks (choose (exactBits 0#1) (top 4) (exactBits 3#4)) 12 3
#guard masks (mixed .bor (exactBits 1#1) (exactBits 4#4)) 10#4 5#4
#guard masks (slice (append (exactBits 1#1) (top 64)) 63 2) 0 2

-- Force the nonconstant paths, including an unknown carry and a limb crossing.
#guard masks (addSub false (⟨6,1⟩ : Bits 4) (exactBits 1)) 5 2
#guard masks (addSub true (⟨7,0⟩ : Bits 4) (exactBits 1)) 0 7
#guard masks (addSub false (⟨14,0⟩ : Bits 4) (exactBits 1)) 12 0
#guard masks (mul (⟨3,0⟩ : Bits 4) ⟨3,0⟩) 15 0
#guard masks (addSub false (exactBits 18446744073709551615#65) (exactBits 1))
  18446744073709551615 18446744073709551616
#guard masks (shift arithmetic (exactBits 8#4) (exactBits 4)) 0 15
#guard masks (shift left (exactBits 0#4) (top 4)) 15 0
#guard masks (shift right (exactBits 1#4) (top 4)) 0 0
#guard masks (shift arithmetic (exactBits (1#512 <<< 511)) (exactBits (1#512 <<< 64)))
  0 (BitVec.allOnes 512)

#guard (bounds (top 1)).signed.lo == -1
#guard (bounds (top 1)).signed.hi == 0
#guard (bounds (⟨0,8⟩ : Bits 4)).signed.hi == -1
#guard (bounds (exactBits (1#64 <<< 63))).signed.lo == -(2^63)
#guard (analysis.known (.var (w := 65) 0)).isNone
#guard (analysis.known (.var (w := 0) 0)).isNone

private def masked : Expr 8 := .bin .band (.var 0) (.lit 15)
#guard pass analysis (.cmp .ult masked (.lit 16)) == .lit 1
#guard pass analysis (.cmp .slt masked (.lit 128)) == .lit 0
#guard pass analysis (.cmp .eq masked (.lit 32)) == .lit 0
#guard pass analysis (.slice masked 4 4) == .lit 0

end Tests.KnownBits
