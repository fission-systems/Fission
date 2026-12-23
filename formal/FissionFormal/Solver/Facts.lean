import FissionFormal.Solver.Word

/-! Consumer proofs. The analysis supplying facts must establish inclusion
of every concrete value. No transfer function is assumed correct globally. -/

namespace Fission.Solver.Word
variable {w : Nat}

structure Bits (w : Nat) where
  zeros : BitVec w
  ones : BitVec w

def Bits.contains (a : Bits w) (x : BitVec w) : Prop :=
  ∀ (i : Nat) (h : i < w), (a.zeros[i] = true → x[i] = false) ∧
    (a.ones[i] = true → x[i] = true)

def Bits.full (a : Bits w) : Prop := (a.zeros ||| a.ones) = BitVec.allOnes w
instance (a : Bits w) : Decidable a.full := by unfold Bits.full; infer_instance

theorem Bits.constant {a : Bits w} {x : BitVec w} (hx : a.contains x) (h : a.full) :
    x = a.ones := by
  apply BitVec.eq_of_getElem_eq
  intro i hi
  have he := congrArg (fun z : BitVec w => z[i]) h
  simp at he
  specialize hx i hi
  grind

theorem Bits.conflict {a b : Bits w} {x y : BitVec w}
    (hx : a.contains x) (hy : b.contains y)
    (h : ((a.zeros &&& b.ones) ||| (a.ones &&& b.zeros)) ≠ 0) : x ≠ y := by
  rintro rfl
  apply h
  apply BitVec.eq_of_getElem_eq
  intro i hi
  specialize hx i hi
  specialize hy i hi
  simp
  grind

def Bits.equal (a b : Bits w) : Option Bool :=
  if (a.zeros ||| a.ones) = 0 ∨ (b.zeros ||| b.ones) = 0 then none
  else if ((a.zeros &&& b.ones) ||| (a.ones &&& b.zeros)) ≠ 0 then some false
  else if a.full ∧ b.full ∧ a.ones = b.ones then some true else none

theorem Bits.equal_sound {a b : Bits w} {x y : BitVec w} {r : Bool}
    (hx : a.contains x) (hy : b.contains y) (h : a.equal b = some r) :
    (x == y) = r := by
  unfold equal at h
  split at h <;> try contradiction
  split at h
  next hd =>
    cases h
    simp [conflict hx hy hd]
  split at h
  next he =>
    cases h
    rw [constant hx he.1, constant hy he.2.1, he.2.2]
    simp
  contradiction

structure Bounds where
  lo : Int
  hi : Int

def Bounds.contains (b : Bounds) (x : Int) : Prop := b.lo ≤ x ∧ x ≤ b.hi

def Bounds.lt (a b : Bounds) : Option Bool :=
  if a.hi < b.lo then some true else if a.lo ≥ b.hi then some false else none

def Bounds.le (a b : Bounds) : Option Bool :=
  if a.hi ≤ b.lo then some true else if a.lo > b.hi then some false else none

theorem Bounds.lt_sound {a b : Bounds} {x y : Int} {r : Bool}
    (hx : a.contains x) (hy : b.contains y) (h : a.lt b = some r) :
    decide (x < y) = r := by
  unfold contains at *
  unfold lt at h
  split at h <;> try split at h
  all_goals cases h <;> simp <;> omega

theorem Bounds.le_sound {a b : Bounds} {x y : Int} {r : Bool}
    (hx : a.contains x) (hy : b.contains y) (h : a.le b = some r) :
    decide (x ≤ y) = r := by
  unfold contains at *
  unfold le at h
  split at h <;> try split at h
  all_goals cases h <;> simp <;> omega

structure Known (w : Nat) where
  bits : Bits w
  unsigned : Bounds
  signed : Bounds

def Known.contains (a : Known w) (x : BitVec w) : Prop :=
  a.bits.contains x ∧ a.unsigned.contains x.toNat ∧ a.signed.contains x.toInt

def knownCompare (op : Cmp) (a b : Known w) : Option Bool :=
  match op with
  | .eq => a.bits.equal b.bits
  | .neq => (a.bits.equal b.bits).map Bool.not
  | .ult => a.unsigned.lt b.unsigned
  | .ule => a.unsigned.le b.unsigned
  | .slt => a.signed.lt b.signed
  | .sle => a.signed.le b.signed
  | .sgt => b.signed.lt a.signed

theorem knownCompare_sound {op : Cmp} {a b : Known w} {x y : BitVec w} {r : Bool}
    (hx : a.contains x) (hy : b.contains y) (h : knownCompare op a b = some r) :
    op.eval x y = BitVec.ofBool r := by
  cases op <;> simp only [knownCompare] at h <;> unfold Cmp.eval <;> congr 1
  · exact Bits.equal_sound hx.1 hy.1 h
  · cases he : a.bits.equal b.bits with
    | none => simp [he] at h
    | some t =>
      simp only [he, Option.map_some, Option.some.injEq] at h
      subst r
      exact congrArg Bool.not (Bits.equal_sound hx.1 hy.1 he)
  · simpa [BitVec.ult_eq_decide_lt, BitVec.lt_def] using Bounds.lt_sound hx.2.1 hy.2.1 h
  · simpa [BitVec.ule_eq_decide_le, BitVec.le_def] using Bounds.le_sound hx.2.1 hy.2.1 h
  · exact BitVec.slt_eq_decide.trans (Bounds.lt_sound hx.2.2 hy.2.2 h)
  · exact BitVec.sle_eq_decide.trans (Bounds.le_sound hx.2.2 hy.2.2 h)
  · exact BitVec.slt_eq_decide.trans (Bounds.lt_sound hy.2.2 hx.2.2 h)

inductive Range (w : Nat) where
  | empty
  | full
  | interval (lo hi : BitVec w)
  | wrapped (lo hi : BitVec w)

def Range.contains (a : Range w) (x : BitVec w) : Prop :=
  match a with
  | .empty => False
  | .full => True
  | .interval lo hi => lo.toNat ≤ x.toNat ∧ x.toNat ≤ hi.toNat
  | .wrapped lo hi => lo.toNat ≤ x.toNat ∨ x.toNat ≤ hi.toNat

def Range.singleton : Range w → Option (BitVec w)
  | .interval lo hi => if lo = hi then some lo else none
  | _ => none

theorem Range.singleton_sound {a : Range w} {x k : BitVec w}
    (hx : a.contains x) (h : a.singleton = some k) : x = k := by
  cases a <;> simp only [singleton] at h <;> try contradiction
  split at h <;> try contradiction
  cases h
  subst_vars
  exact BitVec.eq_of_toNat_eq (Nat.le_antisymm hx.2 hx.1)

structure Analysis where
  known : ∀ {w}, Expr w → Option (Known w)
  range : ∀ {w}, Expr w → Option (Range w)

def Analysis.Sound (A : Analysis) : Prop :=
  (∀ {w} (e : Expr w) k, A.known e = some k → ∀ ρ, k.contains (e.eval ρ)) ∧
  (∀ {w} (e : Expr w) r, A.range e = some r → ∀ ρ, r.contains (e.eval ρ))

def structuralOnly : Analysis := ⟨fun _ => none, fun _ => none⟩

theorem structuralOnly_sound : structuralOnly.Sound := by
  simp [Analysis.Sound, structuralOnly]

def knownFold (A : Analysis) {w : Nat} (e : Expr w) : Option (BitVec w) :=
  match e with
  | .var _ | .lit _ | .mixed .. => none
  | .cmp op x y =>
    match A.known x, A.known y with
    | some a, some b => (knownCompare op a b).map BitVec.ofBool
    | _, _ => none
  | z =>
    match A.known z with
    | some a => if a.bits.full then some a.bits.ones else none
    | none => none

theorem knownFold_sound {A : Analysis} (ha : A.Sound) (ρ : Env)
    {e : Expr w} {k : BitVec w} (h : knownFold A e = some k) :
    e.eval ρ = k := by
  cases e <;> simp only [knownFold] at h <;> try contradiction
  case cmp op x y =>
    split at h <;> try contradiction
    next a b hx hy =>
      cases hr : knownCompare op a b <;> simp [hr] at h
      subst k
      exact knownCompare_sound (ha.1 _ _ hx ρ) (ha.1 _ _ hy ρ) hr
  all_goals
    split at h <;> try contradiction
    rename_i a he
    split at h <;> try contradiction
    cases h
    exact Bits.constant (ha.1 _ _ he ρ).1 ‹_›

def analyze (A : Analysis) (e : Expr w) : Expr w :=
  match knownFold A e with
  | some k => .lit k
  | none =>
    match A.range e with
    | some a => match a.singleton with
      | some k => .lit k
      | none => e
    | none => e

theorem analyze_eval {A : Analysis} (ha : A.Sound) (ρ : Env) (e : Expr w) :
    (analyze A e).eval ρ = e.eval ρ := by
  unfold analyze
  split
  next h => exact (knownFold_sound ha ρ h).symm
  split <;> try rfl
  next a he =>
    split <;> try rfl
    exact (Range.singleton_sound (ha.2 _ _ he ρ) ‹_›).symm

end Fission.Solver.Word
