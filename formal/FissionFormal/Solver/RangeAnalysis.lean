import FissionFormal.Solver.RangeShift
import FissionFormal.Solver.Reduction

/-! Typed tree analysis. Reuse the consumer contract for both range-only
and range + known bits, with one reduction at each node in combined mode. -/
namespace Fission.Solver.Word.Product
variable {w u v : Nat} {p q : Product w} {x y : BitVec w}

def extend (n : Nat) (a : Product w) : Product n :=
  ⟨Bits.extend n a.bits, Range.extend n a.range⟩

theorem extend_sound (h : p.contains x) {n : Nat} (hw : w ≤ n) :
    (extend n p).contains (x.setWidth n) :=
  ⟨Bits.extend_sound h.1 n, Range.extend_sound h.2 hw⟩

def binary (combined : Bool) (op : Bin) (p q : Product w) : Product w :=
  let k := if combined ∧ w ≤ 512 then Bits.binary op p.bits q.bits else Bits.top w
  let a := p.range
  let b := q.range
  ⟨k, match op with
  | .add => a.add b
  | .sub => a.sub b
  | .mul => a.mul b
  | .shl => Range.shift Range.shl a b
  | .lshr => Range.shift Range.lshr a b
  | .ashr => Range.shift Range.ashr a b
  | _ => Range.fromBits k⟩

theorem binary_sound (combined : Bool) (hx : p.contains x) (hy : q.contains y) (op : Bin) :
    (binary combined op p q).contains (op.eval x y) := by
  have hk : (binary combined op p q).bits.contains (op.eval x y) := by
    simp only [binary]
    split
    · exact Bits.binary_sound hx.1 hy.1 op (And.right ‹_›)
    exact Bits.top_sound _
  refine ⟨hk, ?_⟩
  cases op
  case add => exact Range.add_sound hx.2 hy.2
  case sub => exact Range.sub_sound hx.2 hy.2
  case mul => exact Range.mul_sound hx.2 hy.2
  case shl =>
    exact Range.shift_sound (f := Range.shl) hx.2 hy.2 (fun a n => a <<< n)
      (Range.shl_sound hx.2) BitVec.zero_shiftLeft
  case lshr =>
    exact Range.shift_sound (f := Range.lshr) hx.2 hy.2 (fun a n => a >>> n)
      (Range.lshr_sound hx.2) (fun _ => BitVec.zero_ushiftRight)
  case ashr =>
    exact Range.shift_sound (f := Range.ashr) hx.2 hy.2 BitVec.sshiftRight
      (Range.ashr_sound hx.2) (fun _ => BitVec.zero_sshiftRight)
  all_goals exact Range.fromBits_sound hk

def compare (op : Cmp) (p q : Product w) : Product 1 :=
  ⟨Bits.top 1, Range.compare op p.range q.range⟩

theorem compare_sound (hx : p.contains x) (hy : q.contains y) (op : Cmp) :
    (compare op p q).contains (op.eval x y) :=
  ⟨Bits.top_sound _, Range.compare_sound hx.2 hy.2 op⟩

def mixed (combined : Bool) (op : Mixed) (a : Product u) (b : Product v) : Product (op.width u v) :=
  let l := extend (max u v) a
  let r := extend (max u v) b
  match op with
  | .add => binary combined .add l r
  | .sub => binary combined .sub l r
  | .mul => binary combined .mul l r
  | .band => binary combined .band l r
  | .bor => binary combined .bor l r
  | .xor => binary combined .xor l r
  | .udiv => binary combined .udiv l r
  | .urem => binary combined .urem l r
  | .eq => compare .eq l r
  | .neq => compare .neq l r
  | .ult => compare .ult l r
  | .ule => compare .ule l r

theorem mixed_sound (combined : Bool) {a : Product u} {b : Product v} {x : BitVec u} {y : BitVec v}
    (hx : a.contains x) (hy : b.contains y) (op : Mixed) :
    (mixed combined op a b).contains (op.eval x y) := by
  have l := extend_sound hx (Nat.le_max_left u v)
  have r := extend_sound hy (Nat.le_max_right u v)
  cases op
  case add => exact binary_sound combined l r .add
  case sub => exact binary_sound combined l r .sub
  case mul => exact binary_sound combined l r .mul
  case band => exact binary_sound combined l r .band
  case bor => exact binary_sound combined l r .bor
  case xor => exact binary_sound combined l r .xor
  case udiv => exact binary_sound combined l r .udiv
  case urem => exact binary_sound combined l r .urem
  case eq => exact compare_sound l r .eq
  case neq => exact compare_sound l r .neq
  case ult => exact compare_sound l r .ult
  case ule => exact compare_sound l r .ule

def choose (c : Product 1) (p q : Product w) : Product w :=
  ⟨Bits.choose c.bits p.bits q.bits, match c.range.singleton with
  | some k => if k = 1 then p.range else q.range
  | none => p.range.union q.range⟩

theorem choose_sound {c : Product 1} {z : BitVec 1} (hc : c.contains z)
    (hx : p.contains x) (hy : q.contains y) :
    (choose c p q).contains (if z = 1 then x else y) := by
  refine ⟨Bits.choose_sound hc.1 hx.1 hy.1, ?_⟩
  simp only [choose]
  split
  · rename_i h
    rw [Range.singleton_sound hc.2 h]
    split
    · exact hx.2
    · exact hy.2
  split
  · exact Range.union_sound (.inl hx.2)
  · exact Range.union_sound (.inr hy.2)

def finish (combined : Bool) (p : Product w) : Product w :=
  if combined then p.reduce else ⟨Bits.top w, p.range⟩

theorem finish_sound (combined : Bool) (h : p.contains x) :
    (finish combined p).contains x := by
  cases combined
  · exact ⟨Bits.top_sound _,h.2⟩
  · exact reduce_sound h

def inferTree (combined : Bool) {w : Nat} (e : Expr w) : Product w :=
  finish combined <| match e with
  | .lit k => ⟨Bits.exactBits k, Range.point k⟩
  | .var _ => ⟨Bits.top _, .full⟩
  | .bin op l r => binary combined op (inferTree combined l) (inferTree combined r)
  | .mixed op l r => mixed combined op (inferTree combined l) (inferTree combined r)
  | .cmp op l r => compare op (inferTree combined l) (inferTree combined r)
  | .concat l r =>
    let a := inferTree combined l
    let b := inferTree combined r
    ⟨a.bits.append b.bits, a.range.concat b.range⟩
  | .slice p i n =>
    let a := inferTree combined p
    ⟨a.bits.slice i n, a.range.extract i n⟩
  | .mux (u := m) (v := n) c l r => choose (inferTree combined c)
      (extend (max m n) (inferTree combined l)) (extend (max m n) (inferTree combined r))

theorem infer_sound (combined : Bool) (e : Expr w) (ρ : Env) :
    (inferTree combined e).contains (e.eval ρ) := by
  induction e <;> simp only [inferTree, Expr.eval] <;> apply finish_sound
  case lit => exact ⟨Bits.exact_sound _, Range.point_sound _⟩
  case var => exact ⟨Bits.top_sound _, trivial⟩
  case bin l r => exact binary_sound combined l r _
  case mixed l r => exact mixed_sound combined l r _
  case cmp l r => exact compare_sound l r _
  case concat l r => exact ⟨Bits.append_sound l.1 r.1, Range.concat_sound l.2 r.2⟩
  case slice h => exact ⟨Bits.slice_sound h.1 _ _, Range.extract_sound h.2 _ _⟩
  case mux hc l r =>
    exact choose_sound hc (extend_sound l (Nat.le_max_left _ _))
      (extend_sound r (Nat.le_max_right _ _))

def analysis (combined : Bool) : Analysis :=
  ⟨fun {n} e => if combined ∧ 0 < n ∧ n ≤ 64 then some (inferTree combined e).bits.bounds else none,
   fun {n} e => if 0 < n ∧ n ≤ 64 then some (inferTree combined e).range else none⟩

theorem analysis_sound (combined : Bool) : (analysis combined).Sound := by
  constructor
  · intro n e k h ρ
    simp only [analysis] at h
    split at h
    · rename_i hn
      cases h
      exact Bits.bounds_sound (infer_sound combined e ρ).1 hn.2.1
    · contradiction
  · intro n e r h ρ
    simp only [analysis] at h
    split at h
    · cases h
      exact (infer_sound combined e ρ).2
    · contradiction

theorem pass_range_sound (combined : Bool) (e : Expr w) (ρ : Env) :
    (pass (analysis combined) e).eval ρ = e.eval ρ :=
  pass_sound (analysis_sound combined) e ρ

end Fission.Solver.Word.Product
