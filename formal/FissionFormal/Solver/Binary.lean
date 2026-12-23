import FissionFormal.Solver.Arithmetic

/-! Structural binary dispatch. Width equality is enforced by the type.
The five division/remainder opcodes have no structural fold. -/

namespace Fission.Solver.Word
open Foundation
variable {w : Nat}

def identities (op : Bin) (x y : Expr w) : Expr w :=
  let miss := Expr.bin op x y
  match op with
  | .add =>
    if x.literal = some 0 then y else if y.literal = some 0 then x else nestedAdd x y
  | .sub =>
    if y.literal = some 0 then x else if x = y then .lit 0 else nestedSub x y
  | .xor =>
    if x.literal = some 0 then y else if y.literal = some 0 then x
    else if x = y then .lit 0 else nestedXor x y
  | .mul =>
    if x.literal = some 0 then .lit 0 else if y.literal = some 0 then .lit 0
    else if x.literal = some 1 then y else if y.literal = some 1 then x else miss
  | .band =>
    if x.literal = some 0 then .lit 0 else if y.literal = some 0 then .lit 0
    else if x = y then x
    else if x.literal = some (BitVec.allOnes w) then y
    else if y.literal = some (BitVec.allOnes w) then x else miss
  | .bor =>
    if x.literal = some 0 then y else if y.literal = some 0 then x
    else if x = y then x
    else if x.literal = some (BitVec.allOnes w) then .lit (BitVec.allOnes w)
    else if y.literal = some (BitVec.allOnes w) then .lit (BitVec.allOnes w) else miss
  | .shl | .lshr | .ashr =>
    match y.literal with
    | none => miss
    | some n =>
      if n = 0 then x
      else if op ≠ .ashr ∧ w ≤ n.toNat then .lit 0 else miss
  | _ => miss

theorem identities_eval (ρ : Env) (op : Bin) (x y : Expr w) :
    (identities op x y).eval ρ = op.eval (x.eval ρ) (y.eval ρ) := by
  cases op <;> simp only [identities] <;> try rfl
  all_goals repeat' split
  all_goals try rfl
  all_goals
    simp only [lit_iff] at *
    subst_vars
    simp [Expr.eval, Bin.eval, nestedAdd_eval, nestedSub_eval, nestedXor_eval]
  · exact (BitVec.shiftLeft_eq_zero (by omega)).symm
  · exact (BitVec.ushiftRight_eq_zero (by omega)).symm
  · grind

def fold (op : Bin) (x y : BitVec w) : Expr w :=
  match op with
  | .shl => .lit (Foundation.shl x y.toNat)
  | .lshr => .lit (if w ≤ y.toNat then 0 else x >>> y.toNat)
  | .ashr =>
    .lit (if w ≤ y.toNat then (if x.msb then BitVec.allOnes w else 0)
          else BitVec.ofInt w (x.toInt >>> y.toNat))
  | .udiv | .urem | .sdiv | .srem | .smod => .bin op (.lit x) (.lit y)
  | _ => .lit (op.eval x y)

theorem fold_eval (ρ : Env) (op : Bin) (x y : BitVec w) :
    (fold op x y).eval ρ = op.eval x y := by
  cases op <;> try rfl
  · exact shl_eq _ _
  · simp only [fold, Expr.eval, Bin.eval]
    split
    · exact (BitVec.ushiftRight_eq_zero ‹_›).symm
    · rfl
  · simp only [fold, Expr.eval, Bin.eval]
    split
    · exact (overshift x ‹_›).2.2.symm
    · exact BitVec.sshiftRight_eq.symm

def binary (op : Bin) (x y : Expr w) : Expr w :=
  match x.literal, y.literal with
  | some a, some b => fold op a b
  | _, _ => identities op x y

@[simp] theorem binary_eval (ρ : Env) (op : Bin) (x y : Expr w) :
    (binary op x y).eval ρ = op.eval (x.eval ρ) (y.eval ρ) := by
  unfold binary
  split
  · simp only [lit_iff] at *
    subst_vars
    exact fold_eval _ _ _ _
  · exact identities_eval _ _ _ _

def compare (op : Cmp) (x y : Expr w) : Expr 1 :=
  match x.literal, y.literal with
  | some a, some b => .lit (op.eval a b)
  | _, _ =>
    if x = y then
      match op with
      | .eq | .ule | .sle => .lit 1
      | _ => .lit 0
    else .cmp op x y

@[simp] theorem compare_eval (ρ : Env) (op : Cmp) (x y : Expr w) :
    (compare op x y).eval ρ = op.eval (x.eval ρ) (y.eval ρ) := by
  unfold compare
  split
  · simp only [lit_iff] at *
    subst_vars
    rfl
  · split
    · subst y
      cases op <;> simp [Cmp.eval, Expr.eval, BitVec.ult_eq_decide_lt,
        BitVec.ule_eq_decide_le, BitVec.slt_eq_decide, BitVec.sle_eq_decide]
    · rfl

end Fission.Solver.Word
