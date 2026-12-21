import FissionFormal.Solver.Binary
import FissionFormal.Solver.Scan
import FissionFormal.Solver.Facts

/-! Bottom-up composition. The structural theorem has no analysis premise.
The general theorem quantifies over providers satisfying inclusion. -/

namespace Fission.Solver.Word
variable {w : Nat} {A : Analysis}

/-- The first changing structural match wins. Otherwise consult Known
Bits, then Range. A missing fact is an explicit miss. -/
def dispatch (A : Analysis) (input candidate : Expr w) : Expr w :=
  if candidate = input then analyze A input else candidate

theorem dispatch_eval (ha : A.Sound) (ρ : Env) (x y : Expr w) :
    (dispatch A x y).eval ρ = y.eval ρ := by
  unfold dispatch
  split
  · subst y
    exact analyze_eval ha ρ _
  · rfl

def visitMux {u v : Nat} (A : Analysis) (c : Expr 1) (a : Expr u) (b : Expr v)
    (x : Unit → Expr u) (y : Unit → Expr v) : Expr (max u v) :=
  match early c a b x y with
  | some live => live
  | none => dispatch A (.mux c (x ()) (y ())) (mux c (x ()) (y ()))

theorem visitMux_eval {u v : Nat} (ha : A.Sound) (ρ : Env) (c : Expr 1)
    (a : Expr u) (b : Expr v) (x : Unit → Expr u) (y : Unit → Expr v) :
    (visitMux A c a b x y).eval ρ = (Expr.mux c (x ()) (y ())).eval ρ := by
  unfold visitMux
  split
  next h => exact (early_sound h).2.2 ρ
  · rw [dispatch_eval ha, mux_eval]
    rfl

def pass (A : Analysis) {w : Nat} : Expr w → Expr w
  | .var i => .var i
  | .lit x => .lit x
  | .bin op a b =>
    let x := pass A a
    let y := pass A b
    dispatch A (.bin op x y) (binary op x y)
  | .mixed op a b => analyze A (.mixed op (pass A a) (pass A b))
  | .cmp op a b =>
    let x := pass A a
    let y := pass A b
    dispatch A (.cmp op x y) (compare op x y)
  | .concat a b =>
    let x := pass A a
    let y := pass A b
    dispatch A (.concat x y) (concat x y)
  | .slice a i n =>
    let x := pass A a
    dispatch A (.slice x i n) (extract 256 x i n)
  | .mux cond a b =>
    visitMux A (pass A cond) a b (fun _ => pass A a) (fun _ => pass A b)

/-- Width is preserved by construction. Semantic preservation is by
induction over the original tree, including changes below a parent miss. -/
theorem pass_sound (ha : A.Sound) (e : Expr w) (ρ : Env) :
    (pass A e).eval ρ = e.eval ρ := by
  induction e <;> simp only [pass, dispatch_eval ha, analyze_eval ha, binary_eval,
    compare_eval, concat_eval, extract_eval, visitMux_eval ha, Expr.eval, *]

theorem structural_sound (e : Expr w) (ρ : Env) :
    (pass structuralOnly e).eval ρ = e.eval ρ :=
  pass_sound structuralOnly_sound e ρ

inductive Failure where
  | unsupported
  | invalidResult
  deriving DecidableEq, Repr

/-- Reject invalid input and surface invariant failures separately. A
budget failure in the model returns the original expression. -/
def checked (A : Analysis) (e : Expr w) (budgetOK : Bool) : Except Failure (Expr w) :=
  if !e.valid then .error .unsupported
  else if !budgetOK then .ok e
  else
    let out := pass A e
    if out.valid then .ok out else .error .invalidResult

theorem checked_sound (ha : A.Sound) {e out : Expr w} {ok : Bool}
    (h : checked A e ok = .ok out) :
    e.valid = true ∧ out.valid = true ∧ ∀ ρ, out.eval ρ = e.eval ρ := by
  unfold checked at h
  split at h <;> try contradiction
  rename_i hv
  simp at hv
  split at h
  · cases h
    exact ⟨hv, hv, fun _ => rfl⟩
  dsimp only at h
  split at h <;> try contradiction
  cases h
  exact ⟨hv, ‹_›, pass_sound ha e⟩

end Fission.Solver.Word
