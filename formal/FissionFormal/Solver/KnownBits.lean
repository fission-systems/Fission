import FissionFormal.Solver.Ripple
import FissionFormal.Solver.Soundness

/-! Bottom-up Known Bits on typed trees. No assertion facts, aliases,
range propagation or reduced-product pass enter this analysis. -/

namespace Fission.Solver.Word.Bits

variable {w u v : Nat} {a b : Bits w} {x y : BitVec w}

def emptyMask (a : Bits w) : Bool := (a.zeros ||| a.ones) == 0

/-- The no-information shortcut follows widening and precedes the u64 path. -/
def addSub (sub : Bool) (a b : Bits w) : Bits w :=
  if a.emptyMask || b.emptyMask then top w
  else if w ≤ 64 ∧ a.full ∧ b.full then exactBits (arith sub a.ones b.ones)
  else ripple sub a b

def mul (a b : Bits w) : Bits w :=
  if w ≤ 64 ∧ a.full ∧ b.full then exactBits (a.ones * b.ones)
  else product a b

theorem addSub_sound (hx : a.contains x) (hy : b.contains y) (sub : Bool) :
    (addSub sub a b).contains (arith sub x y) := by
  unfold addSub
  split
  · exact top_sound _
  split
  · rename_i h
    rw [constant hx h.2.1, constant hy h.2.2]
    exact exact_sound _
  · exact ripple_sound hx hy sub

theorem mul_sound (hx : a.contains x) (hy : b.contains y) :
    (a.mul b).contains (x * y) := by
  unfold mul
  split
  · rename_i h
    rw [constant hx h.2.1, constant hy h.2.2]
    exact exact_sound _
  · exact product_sound hx hy

/-- Rust uses 512 as the overshift sentinel for wide constants with a high bit. -/
def distance (b : Bits w) :=
  if 64 < w ∧ 65536 ≤ b.ones.toNat then 512 else b.ones.toNat

def shift (f : Bits w → Nat → Bits w) (a b : Bits w) : Bits w :=
  if b.full then f a b.distance
  else if a.zeros = BitVec.allOnes w then exactBits 0 else top w

theorem shift_distance (h : b.contains y) (hw : w ≤ 512) (hb : b.full) :
    (x <<< b.distance) = (x <<< y.toNat) ∧
    (x >>> b.distance) = (x >>> y.toNat) ∧
    x.sshiftRight b.distance = x.sshiftRight y.toNat := by
  rw [constant h hb]
  unfold distance
  split
  · refine ⟨?_, ?_, ?_⟩ <;> apply BitVec.eq_of_getElem_eq <;> intro i hi
    · simp [BitVec.getElem_shiftLeft, show i < 512 by omega, show i < b.ones.toNat by omega]
    · simp only [BitVec.getElem_ushiftRight]
      rw [BitVec.getLsbD_of_ge _ _ (by omega), BitVec.getLsbD_of_ge _ _ (by omega)]
    · simp only [BitVec.getElem_sshiftRight]
      split <;> try omega
      split <;> first | omega | rfl
  · exact ⟨rfl,rfl,rfl⟩

theorem shifts_sound (hx : a.contains x) (hy : b.contains y) (hw : w ≤ 512) :
    (shift left a b).contains (x <<< y.toNat) ∧
    (shift right a b).contains (x >>> y.toNat) ∧
    (shift arithmetic a b).contains (x.sshiftRight y.toNat) := by
  unfold shift
  split
  · rename_i hb
    obtain ⟨hl,hr,hs⟩ := shift_distance (x := x) hy hw hb
    rw [← hl, ← hr, ← hs]
    exact shift_sound hx _
  split
  · rename_i hz
    have he : x = 0 := by
      apply BitVec.eq_of_getElem_eq
      intro i hi
      simpa using (hx i hi).1 (by simp [hz])
    subst x
    simp [exact_sound]
  · exact ⟨top_sound _, top_sound _, top_sound _⟩

def binary (op : Bin) (a b : Bits w) : Bits w :=
  match op with
  | .add => addSub false a b
  | .sub => addSub true a b
  | .mul => mul a b
  | .band => band a b
  | .bor => bor a b
  | .xor => bxor a b
  | .shl => shift left a b
  | .lshr => shift right a b
  | .ashr => shift arithmetic a b
  | .udiv | .urem | .sdiv | .srem | .smod => top w

theorem binary_sound (hx : a.contains x) (hy : b.contains y) (op : Bin) (hw : w ≤ 512) :
    (binary op a b).contains (op.eval x y) := by
  obtain ⟨ha,ho,hx'⟩ := logic_sound hx hy
  obtain ⟨hl,hr,hs⟩ := shifts_sound hx hy hw
  cases op
  case add => exact addSub_sound hx hy false
  case sub => exact addSub_sound hx hy true
  case mul => exact mul_sound hx hy
  case band => exact ha
  case bor => exact ho
  case xor => exact hx'
  case shl => exact hl
  case lshr => exact hr
  case ashr => exact hs
  all_goals exact top_sound _

def mixed (op : Mixed) (a : Bits u) (b : Bits v) : Bits (op.width u v) :=
  let p := extend (max u v) a
  let q := extend (max u v) b
  match op with
  | .add => addSub false p q
  | .sub => addSub true p q
  | .mul => mul p q
  | .band => band p q
  | .bor => bor p q
  | .xor => bxor p q
  | .udiv | .urem => top (max u v)
  | .eq | .neq | .ult | .ule => top 1

theorem mixed_sound {a : Bits u} {b : Bits v} {x : BitVec u} {y : BitVec v}
    (hx : a.contains x) (hy : b.contains y) (op : Mixed) :
    (mixed op a b).contains (op.eval x y) := by
  have hp := extend_sound hx (max u v)
  have hq := extend_sound hy (max u v)
  obtain ⟨ha,ho,hxor⟩ := logic_sound hp hq
  cases op
  case add => exact addSub_sound hp hq false
  case sub => exact addSub_sound hp hq true
  case mul => exact mul_sound hp hq
  case band => exact ha
  case bor => exact ho
  case xor => exact hxor
  all_goals exact top_sound _

def choose (c : Bits 1) (t f : Bits w) : Bits w :=
  if c.full then (if c.ones = 1 then t else f) else t.join f

theorem choose_sound {c : Bits 1} {z : BitVec 1}
    (hc : c.contains z) (hx : a.contains x) (hy : b.contains y) :
    (choose c a b).contains (if z = 1 then x else y) := by
  unfold choose
  split
  · rename_i h
    rw [constant hc h]
    split <;> assumption
  · split
    · exact join_sound (.inl hx)
    · exact join_sound (.inr hy)

def inferBits {w : Nat} (e : Expr w) : Bits w :=
  match e with
  | .lit k => exactBits k
  | .var _ | .cmp .. => top _
  | .bin op p q => if w ≤ 512 then binary op (inferBits p) (inferBits q) else top w
  | .mixed op p q => mixed op (inferBits p) (inferBits q)
  | .concat p q => append (inferBits p) (inferBits q)
  | .slice p i n => slice (inferBits p) i n
  | .mux (u := m) (v := n) c p q => choose (inferBits c)
      (extend (max m n) (inferBits p)) (extend (max m n) (inferBits q))

theorem infer_sound (e : Expr w) (ρ : Env) : (inferBits e).contains (e.eval ρ) := by
  induction e <;> simp only [inferBits, Expr.eval]
  case bin ihx ihy =>
    split
    · exact binary_sound ihx ihy _ ‹_›
    · exact top_sound _
  case mixed ihx ihy => exact mixed_sound ihx ihy _
  case concat ihx ihy => exact append_sound ihx ihy
  case slice ih => exact slice_sound ih _ _
  case mux ihc iht ihf => exact choose_sound ihc (extend_sound iht _) (extend_sound ihf _)
  case lit => exact exact_sound _
  all_goals exact top_sound _

theorem infer_consistent (e : Expr w) : (inferBits e).consistent :=
  consistent_iff.mpr ⟨_, infer_sound e (fun _ => 0)⟩

/-- Publish comparison bounds only in the scalar consumer domain. -/
def analysis : Analysis :=
  ⟨fun {n} e => if 0 < n ∧ n ≤ 64 then some (inferBits e).bounds else none, fun _ => none⟩

theorem analysis_sound : analysis.Sound := by
  constructor
  · intro n e k h ρ
    simp only [analysis] at h
    split at h
    · rename_i hn
      cases h
      exact bounds_sound (infer_sound e ρ) hn.1
    · contradiction
  · simp [analysis]

theorem pass_known_sound (e : Expr w) (ρ : Env) :
    (pass analysis e).eval ρ = e.eval ρ :=
  pass_sound analysis_sound e ρ

end Fission.Solver.Word.Bits
