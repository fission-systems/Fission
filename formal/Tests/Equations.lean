import FissionFormal.Solver.EquationScope

namespace Tests.Equations
open Fission.Solver Fission.Solver.Word Fission.Solver.Word.Equation

private def x : Expr 8 := .var 0
private def y : Expr 8 := .var 1
private def times (a : BitVec 8) (e : Expr 8) := Expr.bin .mul (.lit a) e
private def env (a b : Nat) : Env := fun i => BitVec.ofNat 64 (if i = 0 then a else b)

#guard newton 1#1 6 == 1
#guard newton 3#32 6 == 0xaaaaaaab
#guard (BitVec.allOnes 64) * newton (BitVec.allOnes 64) 6 == 1
private def wide : Expr 64 := .var 0
#guard rewrite (.bin .mul (.lit (1#64 <<< 63)) wide) (.lit (1#64 <<< 63)) 0 ==
  .cmp .eq (.slice wide 0 1) (.lit 1)
#guard rewrite (.bin .mul (.lit (1#64 <<< 63)) wide) (.lit 1) 0 == .lit 0
#guard (normalize (.bin .add x x) (times 2 x)).ts.isEmpty
#guard (rewrite x x 0) == .lit 1
#guard rewrite (.bin .add x (.lit 1)) x 0 == .lit 0
#guard rewrite (times 6 x) (.lit 15) 0 == .lit 0
#guard rewrite (times 3 x) (.lit 15) 0 == .cmp .eq x (.lit 5)
#guard rewrite (times 4 x) (.lit 12) 0 == .cmp .eq (.slice x 0 6) (.lit 3)
#guard [3,67,131,195].all fun a => (rewrite (times 4 x) (.lit 12) 0).eval (env a 0) == 1
#guard (rewrite (times 4 x) (.lit 12) 0).eval (env 4 0) == 0
#guard rewrite (times 3 x) (.lit 15) 1 == .cmp .eq (times 3 x) (.lit 15)
#guard rewrite (.var (w := 0) 0) (.lit 0) 0 == .cmp .eq (.var (w := 0) 0) (.lit 0)
#guard rewrite (.var (w := 65) 0) (.lit 0) 0 == .cmp .eq (.var (w := 65) 0) (.lit 0)

private def lhs := Expr.bin .add (times 2 x) (times 4 y)
#guard (rewrite lhs (.lit 6) 0).eval (env 1 1) == 1
#guard (rewrite lhs (.lit 6) 0).eval (env 2 1) == 0
#guard rewrite lhs (.lit 6) 1 == .cmp .eq lhs (.lit 6)
#guard (rewrite (times 3 (.bin .mul x y)) (.lit 18) 0).eval (env 2 3) == 1

private def base : Request := ⟨8, x, .lit 5, 0, true⟩
private def extra : Request := ⟨8, .bin .add x y, .lit 7, 0, true⟩
private def partialDef : Request := ⟨8, times 4 x, .lit 12, 0, true⟩
#guard (run [] [partialDef]).2.isEmpty
#guard (run [] [{base with cache := false}]).2.isEmpty
#guard (run [] [base, extra]).2.length == 2
#guard (query [base] [extra]).2.length == 1
#guard (query [base] [extra]).1.all fun p => p.eval (env 5 2) == 1
#guard (query [base] [{extra with right := .lit 8}]).1.all fun p => p.eval (env 5 3) == 1
#guard (query [base] [{base with right := .lit 6}]).1.contains (.lit 0)

end Tests.Equations
