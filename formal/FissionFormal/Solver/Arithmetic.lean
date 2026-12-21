import FissionFormal.Solver.Word

/-! Nested matches in simplify_add, simplify_sub, cancel_xor and xor_with_const.
The final argument of a directional search is the result on a miss. -/

namespace Fission.Solver.Word
variable {w : Nat}

def merge (op : Op) (x : Expr w) (k : BitVec w) : Expr w :=
  if k = 0 then x else
  .bin (match op with | .add => .add | .sub => .sub | .xor => .xor) x (.lit k)

@[simp] theorem merge_eval (ρ : Env) (op : Op) (x : Expr w) (k : BitVec w) :
    (merge op x k).eval ρ = op.eval (x.eval ρ) k := by
  cases op <;> unfold merge <;> split <;> simp_all [Expr.eval, Op.eval, Bin.eval]

theorem lit_iff {x : Expr w} {k} : x.literal = some k ↔ x = .lit k :=
  ⟨literal_spec, by rintro rfl; rfl⟩

theorem bin_iff {x a b : Expr w} {op} :
    x.binary = some (op, a, b) ↔ x = .bin op a b :=
  ⟨binary_spec, by rintro rfl; rfl⟩

def addSide (left : Bool) (x y miss : Expr w) : Expr w :=
  match x.binary with
  | some (.add, a, b) =>
    let (base, extra) := if left then (a, b) else (b, a)
    match extra.literal, y.literal with
    | some c, some d => merge .add base (c + d)
    | _, _ => miss
  | some (.sub, a, b) => if b = y then a else miss
  | _ => miss

theorem addSide_eval (ρ : Env) (left : Bool) (x y miss : Expr w)
    (h : miss.eval ρ = x.eval ρ + y.eval ρ) :
    (addSide left x y miss).eval ρ = x.eval ρ + y.eval ρ := by
  unfold addSide
  split
  · cases left <;> dsimp <;> split <;> try exact h
    all_goals
      simp only [bin_iff, lit_iff] at *
      subst_vars
      simp only [merge_eval, Expr.eval, Op.eval, Bin.eval, ← BitVec.add_assoc]
    rw [BitVec.add_comm (Expr.eval _ _) _]
  · split
    · simp only [bin_iff] at *
      subst_vars
      simp [Expr.eval, Bin.eval, BitVec.sub_add_cancel]
    · exact h
  · exact h

def nestedAdd (x y : Expr w) : Expr w :=
  addSide true x y (addSide false y x (.bin .add x y))

theorem nestedAdd_eval (ρ : Env) (x y : Expr w) :
    (nestedAdd x y).eval ρ = x.eval ρ + y.eval ρ := by
  apply addSide_eval
  rw [BitVec.add_comm]
  apply addSide_eval
  exact BitVec.add_comm _ _

def nestedSub (x y : Expr w) : Expr w :=
  let miss := Expr.bin .sub x y
  match x.binary with
  | some (.add, a, b) =>
    if b = y then a else if a = y then b else
    match b.literal, y.literal with
    | some c, some d => merge .add a (c - d)
    | _, _ => miss
  | some (.sub, a, b) =>
    match b.literal, y.literal with
    | some c, some d => merge .sub a (c + d)
    | _, _ => miss
  | _ => miss

theorem nestedSub_eval (ρ : Env) (x y : Expr w) :
    (nestedSub x y).eval ρ = x.eval ρ - y.eval ρ := by
  unfold nestedSub
  dsimp only
  split
  · split
    · simp only [bin_iff] at *
      subst_vars
      exact (BitVec.add_sub_cancel _ _).symm
    split
    · simp only [bin_iff] at *
      subst_vars
      simp only [Expr.eval, Bin.eval]
      rw [BitVec.add_comm, BitVec.add_sub_cancel]
    split <;> try rfl
    simp only [bin_iff, lit_iff] at *
    subst_vars
    simp [Expr.eval, Bin.eval, Op.eval, BitVec.sub_eq_add_neg, BitVec.add_assoc]
  · split <;> try rfl
    simp only [bin_iff, lit_iff] at *
    subst_vars
    simp [Expr.eval, Bin.eval, Op.eval, BitVec.sub_sub]
  · rfl

/-- Shared constant merge for cancel_xor and the one-bit Ite inversion. -/
def xorConst (x : Expr w) (k : BitVec w) : Expr w :=
  match x.literal with
  | some c => .lit (c ^^^ k)
  | none =>
    if k = 0 then x else
    match x.binary with
    | some (.xor, a, b) =>
      match b.literal, a.literal with
      | some c, _ => merge .xor a (c ^^^ k)
      | _, some c => merge .xor b (c ^^^ k)
      | _, _ => .bin .xor x (.lit k)
    | _ => .bin .xor x (.lit k)

theorem xorConst_eval (ρ : Env) (x : Expr w) (k : BitVec w) :
    (xorConst x k).eval ρ = x.eval ρ ^^^ k := by
  unfold xorConst
  split
  · simp only [lit_iff] at *
    subst_vars
    rfl
  · split
    · subst k
      simp
    split <;> try rfl
    split <;> try rfl
    all_goals
      simp only [bin_iff, lit_iff] at *
      subst_vars
      simp only [merge_eval, Op.eval, Expr.eval, Bin.eval, ← BitVec.xor_assoc]
    rw [BitVec.xor_comm _ (Expr.eval _ _)]

def xorSide (x y miss : Expr w) : Expr w :=
  match x.binary with
  | some (.xor, a, b) =>
    if b = y then a else if a = y then b else
    match y.literal with
    | some k => if b.literal.isSome || a.literal.isSome then xorConst x k else miss
    | none => miss
  | _ => miss

theorem xorSide_eval (ρ : Env) (x y miss : Expr w)
    (h : miss.eval ρ = x.eval ρ ^^^ y.eval ρ) :
    (xorSide x y miss).eval ρ = x.eval ρ ^^^ y.eval ρ := by
  unfold xorSide
  split <;> try exact h
  split
  · simp only [bin_iff] at *
    subst_vars
    simp [Expr.eval, Bin.eval, BitVec.xor_assoc]
  split
  · simp only [bin_iff] at *
    subst_vars
    simp only [Expr.eval, Bin.eval]
    rw [BitVec.xor_comm, ← BitVec.xor_assoc, BitVec.xor_self]
    simp
  split <;> try exact h
  split <;> try exact h
  simp only [lit_iff] at *
  subst_vars
  exact xorConst_eval _ _ _

def nestedXor (x y : Expr w) : Expr w :=
  xorSide x y (xorSide y x (.bin .xor x y))

theorem nestedXor_eval (ρ : Env) (x y : Expr w) :
    (nestedXor x y).eval ρ = x.eval ρ ^^^ y.eval ρ := by
  apply xorSide_eval
  rw [BitVec.xor_comm]
  apply xorSide_eval
  exact BitVec.xor_comm _ _

end Fission.Solver.Word
