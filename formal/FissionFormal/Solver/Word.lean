import FissionFormal.Solver.Rewrite

/-! Typed scalar expressions for structural word simplification.
Widths are bits. The evaluator is total, including on out-of-domain
widths. The checked entry point below restricts the supported fragment. -/

namespace Fission.Solver.Word
open Foundation

inductive Bin where
  | add | sub | xor | mul | band | bor | shl | lshr | ashr
  | udiv | urem | sdiv | srem | smod
  deriving DecidableEq, Repr

inductive Cmp where
  | eq | neq | ult | ule | slt | sle | sgt
  deriving DecidableEq, Repr

section
variable {w : Nat}

def Bin.eval (op : Bin) (x y : BitVec w) : BitVec w :=
  match op with
  | .add => x + y
  | .sub => x - y
  | .xor => x ^^^ y
  | .mul => x * y
  | .band => x &&& y
  | .bor => x ||| y
  | .shl => x <<< y.toNat
  | .lshr => x >>> y.toNat
  | .ashr => x.sshiftRight y.toNat
  | .udiv => SMT.udiv x y
  | .urem => SMT.urem x y
  | .sdiv => SMT.sdiv x y
  | .srem => SMT.srem x y
  | .smod => SMT.smod x y

def Cmp.eval (op : Cmp) (x y : BitVec w) : BitVec 1 :=
  BitVec.ofBool <| match op with
  | .eq => x == y
  | .neq => x != y
  | .ult => x.ult y
  | .ule => x.ule y
  | .slt => x.slt y
  | .sle => x.sle y
  | .sgt => y.slt x

end

/-- Native mixed-width arithmetic and comparisons zero-extend their
operands. Keep their parents opaque to equal-width structural matches. -/
inductive Mixed where
  | add | sub | mul | band | bor | xor | udiv | urem | eq | neq | ult | ule
  deriving DecidableEq, Repr

def Mixed.width (op : Mixed) (u v : Nat) : Nat :=
  match op with
  | .eq | .neq | .ult | .ule => 1
  | _ => max u v

def Mixed.eval {u v : Nat} (op : Mixed) (a : BitVec u) (b : BitVec v) :
    BitVec (op.width u v) :=
  let x := a.setWidth (max u v)
  let y := b.setWidth (max u v)
  match op with
  | .add => x + y
  | .sub => x - y
  | .mul => x * y
  | .band => x &&& y
  | .bor => x ||| y
  | .xor => x ^^^ y
  | .udiv => SMT.udiv x y
  | .urem => SMT.urem x y
  | .eq => Cmp.eq.eval x y
  | .neq => Cmp.neq.eval x y
  | .ult => Cmp.ult.eval x y
  | .ule => Cmp.ule.eval x y

inductive Expr : Nat → Type where
  | var (id : Nat) : Expr w
  | lit (x : BitVec w) : Expr w
  | bin (op : Bin) (x y : Expr w) : Expr w
  | mixed (op : Mixed) (x : Expr u) (y : Expr v) : Expr (op.width u v)
  | cmp (op : Cmp) (x y : Expr w) : Expr 1
  | concat (hi : Expr u) (lo : Expr v) : Expr (u + v)
  | slice (x : Expr w) (i n : Nat) : Expr n
  | mux (c : Expr 1) (t : Expr u) (f : Expr v) : Expr (max u v)
  deriving Repr

variable {w u v : Nat}

def Expr.eval (ρ : Env) {w : Nat} : Expr w → BitVec w
  | .var i => (ρ i).setWidth _
  | .lit x => x
  | .bin op x y => op.eval (x.eval ρ) (y.eval ρ)
  | .mixed op x y => op.eval (x.eval ρ) (y.eval ρ)
  | .cmp op x y => op.eval (x.eval ρ) (y.eval ρ)
  | .concat x y => x.eval ρ ++ y.eval ρ
  | .slice x i n => (x.eval ρ).extractLsb' i n
  | .mux c t f => if c.eval ρ = 1 then (t.eval ρ).setWidth _ else (f.eval ρ).setWidth _

def Expr.literal : Expr w → Option (BitVec w)
  | .lit x => some x
  | _ => none

theorem literal_spec {x : Expr w} {k : BitVec w} (h : x.literal = some k) :
    x = .lit k := by
  cases x <;> simp_all [Expr.literal]

def Expr.binary : Expr w → Option (Bin × Expr w × Expr w)
  | .bin op x y => some (op, x, y)
  | _ => none

theorem binary_spec {x a b : Expr w} {op : Bin} (h : x.binary = some (op,a,b)) :
    x = .bin op a b := by
  cases x <;> simp_all [Expr.binary]

def Expr.valid {w : Nat} (e : Expr w) : Bool :=
  wordWidth w && match e with
    | .var _ | .lit _ => true
    | .mixed (u := a) (v := b) _ x y => decide (a ≠ b) && x.valid && y.valid
    | .bin _ x y | .cmp _ x y | .concat x y => x.valid && y.valid
    | .slice (w := m) x i n => x.valid && decide (i + n ≤ m)
    | .mux c t f => c.valid && t.valid && f.valid

/-- Widths are part of the key, as they are in an interned node. -/
inductive Key where
  | var (w id : Nat)
  | lit (w k : Nat)
  | bin (op : Bin) (x y : Key)
  | mixed (op : Mixed) (x y : Key)
  | cmp (op : Cmp) (x y : Key)
  | concat (hi lo : Key)
  | slice (x : Key) (i n : Nat)
  | mux (c t f : Key)
  deriving DecidableEq

def Expr.key {w : Nat} : Expr w → Key
  | .var id => .var w id
  | .lit k => .lit w k.toNat
  | .bin op x y => .bin op x.key y.key
  | .mixed op x y => .mixed op x.key y.key
  | .cmp op x y => .cmp op x.key y.key
  | .concat x y => .concat x.key y.key
  | .slice x i n => .slice x.key i n
  | .mux c t f => .mux c.key t.key f.key

theorem key_injective {x : Expr u} {y : Expr v} (h : x.key = y.key) :
    u = v ∧ HEq x y := by
  induction x generalizing v <;> cases y <;> simp [Expr.key] at h
  all_goals grind [BitVec.eq_of_toNat_eq]

instance : DecidableEq (Expr w) := fun x y =>
  if h : x.key = y.key then isTrue (eq_of_heq (key_injective h).2)
  else isFalse (fun e => h (congrArg Expr.key e))

end Fission.Solver.Word
