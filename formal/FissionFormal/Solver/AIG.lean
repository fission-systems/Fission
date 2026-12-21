import Std

/-! Append-only AIG semantics. The newest node is the list head. Its
one-based index is the new length, so earlier edges never move. -/
namespace Fission.Solver.AIG

abbrev Values := Nat → Bool

structure Lit where
  idx : Nat
  inv : Bool
  deriving DecidableEq, Repr

def Lit.flip (a : Lit) : Lit := ⟨a.idx, !a.inv⟩
def Lit.read (v : Values) (a : Lit) : Bool :=
  (if a.idx = 0 then false else v a.idx) ^^ a.inv

@[simp] theorem flip_read (v : Values) (a : Lit) :
    a.flip.read v = !a.read v := by
  simp only [Lit.flip, Lit.read]
  split <;> cases a.inv <;> simp_all

inductive Node where
  | input
  | gate (a b : Lit)

abbrev Graph := List Node

def Node.ok (n : Nat) : Node → Prop
  | .input => True
  | .gate a b => 0 < a.idx ∧ a.idx ≤ n ∧ 0 < b.idx ∧ b.idx ≤ n

def Valid : Graph → Prop
  | [] => True
  | t :: g => Valid g ∧ t.ok g.length

def Node.value (x v : Values) (i : Nat) : Node → Bool
  | .input => x i
  | .gate a b => a.read v && b.read v

def run (x : Values) : Graph → Values
  | [] => x
  | t :: g => fun i =>
    if i = g.length + 1 then t.value x (run x g) i else run x g i

def Agree (n : Nat) (v w : Values) := ∀ i, 0 < i → i ≤ n → v i = w i

theorem read_agree {n : Nat} {v w : Values} (h : Agree n v w) (a : Lit)
    (ha : a.idx ≤ n) : a.read v = a.read w := by
  unfold Lit.read
  split
  · rfl
  · rw [h a.idx (by omega) ha]

theorem older (x : Values) (t : Node) (g : Graph) :
    Agree g.length (run x (t :: g)) (run x g) := by
  intro i _ hi
  simp [run, show i ≠ g.length + 1 by omega]

theorem gate_read (g : Graph) (a b : Lit) (x : Values) :
    Lit.read (run x (.gate a b :: g)) ⟨g.length + 1, false⟩ =
      (a.read (run x g) && b.read (run x g)) := by
  simp [Lit.read, run, Node.value]

/-- Search either order of the pair, abstracting the strash table. -/
def lookup (a b : Lit) : Graph → Option Nat
  | [] => none
  | .input :: g => lookup a b g
  | .gate c d :: g =>
    if (a = c ∧ b = d) ∨ (a = d ∧ b = c) then some (g.length + 1)
    else lookup a b g

theorem lookup_sound {g : Graph} {a b : Lit} {i : Nat} (vg : Valid g)
    (hit : lookup a b g = some i) :
    a.idx ≤ g.length ∧ b.idx ≤ g.length ∧ i ≤ g.length ∧ ∀ x, Lit.read (run x g) ⟨i, false⟩ =
      (a.read (run x g) && b.read (run x g)) := by
  induction g with
  | nil => simp [lookup] at hit
  | cons t g ih =>
    obtain ⟨valid, ok⟩ := vg
    have reuse (h : lookup a b g = some i) :
        a.idx ≤ (t :: g).length ∧ b.idx ≤ (t :: g).length ∧ i ≤ (t :: g).length ∧ ∀ x, Lit.read (run x (t :: g)) ⟨i, false⟩ =
          (a.read (run x (t :: g)) && b.read (run x (t :: g))) := by
      obtain ⟨ha, hb, bound, eq⟩ := ih valid h
      refine ⟨Nat.le_succ_of_le ha, Nat.le_succ_of_le hb, Nat.le_succ_of_le bound, fun x => ?_⟩
      rw [read_agree (older x t g) ⟨i, false⟩ bound, read_agree (older x t g) a ha,
          read_agree (older x t g) b hb, eq]
    cases t with
    | input => exact reuse hit
    | gate c d =>
      simp only [lookup] at hit
      split at hit
      · rename_i p
        injection hit with hi
        subst i
        obtain ⟨_, hc, _, hd⟩ := ok
        rcases p with ⟨ha, hb⟩ | ⟨ha, hb⟩ <;> subst a <;> subst b <;>
          refine ⟨by simp; omega, by simp; omega, by simp, fun x => ?_⟩ <;>
          rw [gate_read] <;>
          rw [read_agree (older x _ g) c hc, read_agree (older x _ g) d hd] <;>
          simp [Bool.and_comm]
      · exact reuse hit

/-- A successful construction preserves the old graph and its literal values. -/
structure Extends (g h : Graph) : Prop where
  valid : Valid h
  size : g.length ≤ h.length
  keep : ∀ x, Agree g.length (run x h) (run x g)

theorem Extends.refl {g : Graph} (vg : Valid g) : Extends g g :=
  ⟨vg, Nat.le_refl _, fun _ _ _ _ => rfl⟩

theorem Extends.trans {g h k : Graph} (a : Extends g h) (b : Extends h k) : Extends g k :=
  ⟨b.valid, Nat.le_trans a.size b.size, fun x i p q =>
    (b.keep x i p (Nat.le_trans q a.size)).trans (a.keep x i p q)⟩

def zero : Lit := ⟨0, false⟩

def addAnd (g : Graph) (a b : Lit) : Graph × Lit :=
  if a.idx = 0 then (g, if a.inv then b else zero)
  else if b.idx = 0 then (g, if b.inv then a else zero)
  else if a = b then (g, a)
  else if a = b.flip then (g, zero)
  else match lookup a b g with
    | some i => (g, ⟨i, false⟩)
    | none => (.gate a b :: g, ⟨g.length + 1, false⟩)

def Builds (g : Graph) (p : Graph × Lit) (f : Values → Bool) : Prop :=
  Extends g p.1 ∧ p.2.idx ≤ p.1.length ∧ ∀ x, p.2.read (run x p.1) = f x

theorem addAnd_sound {g : Graph} (vg : Valid g) {a b : Lit}
    (ha : a.idx ≤ g.length) (hb : b.idx ≤ g.length) :
    Builds g (addAnd g a b) (fun x => a.read (run x g) && b.read (run x g)) := by
  unfold addAnd
  split
  · rename_i h
    cases hi : a.inv <;> simp [Builds, Extends.refl vg, zero, Lit.read, h, hi, hb]
  split
  · rename_i h
    cases hi : b.inv <;> simp [Builds, Extends.refl vg, zero, Lit.read, h, hi, ha]
  split
  · subst a
    exact ⟨Extends.refl vg, hb, fun _ => by simp⟩
  split
  · subst a
    refine ⟨Extends.refl vg, by simp [zero], fun x => ?_⟩
    simp only [flip_read]
    cases b.read (run x g) <;> rfl
  split
  · rename_i i hit
    obtain ⟨_, _, bound, eq⟩ := lookup_sound vg hit
    exact ⟨Extends.refl vg, bound, eq⟩
  · exact ⟨⟨⟨vg, by exact ⟨by omega, ha, by omega, hb⟩⟩, Nat.le_succ _, fun x => older x _ _⟩,
      Nat.le_refl _, gate_read g a b⟩

/-- A bit formula over wires in the original DAG. -/
inductive Bit where
  | wire (a : Lit)
  | neg (a : Bit)
  | conj (a b : Bit)

def Bit.eval (v : Values) : Bit → Bool
  | .wire a => a.read v
  | .neg a => !(a.eval v)
  | .conj a b => a.eval v && b.eval v

def Bit.bound : Bit → Nat
  | .wire a => a.idx
  | .neg a => a.bound
  | .conj a b => max a.bound b.bound

def blast (g : Graph) : Bit → Graph × Lit
  | .wire a => (g, a)
  | .neg a => let (h, r) := blast g a; (h, r.flip)
  | .conj a b =>
    let (h, r) := blast g a
    let (k, s) := blast h b
    addAnd k r s

theorem Bit.stable {g h : Graph} (e : Extends g h) (x : Values) (b : Bit)
    (ok : b.bound ≤ g.length) : b.eval (run x h) = b.eval (run x g) := by
  induction b with
  | wire a => exact read_agree (e.keep x) a ok
  | neg a ih => simp only [eval, ih ok]
  | conj a b ia ib =>
    rw [bound, Nat.max_le] at ok
    simp only [eval, ia ok.1, ib ok.2]

theorem blast_sound {g : Graph} (vg : Valid g) (e : Bit) (ok : e.bound ≤ g.length) :
    Builds g (blast g e) (fun x => e.eval (run x g)) := by
  induction e generalizing g with
  | wire a => exact ⟨Extends.refl vg, ok, fun _ => rfl⟩
  | neg a ih =>
    obtain ⟨ext, bound, eq⟩ := ih vg ok
    exact ⟨ext, bound, fun x => (flip_read _ _).trans (congrArg Bool.not (eq x))⟩
  | conj a b ia ib =>
    rw [Bit.bound, Nat.max_le] at ok
    obtain ⟨ea, ha, ra⟩ := ia vg ok.1
    obtain ⟨eb, hb, rb⟩ := ib ea.valid (Nat.le_trans ok.2 ea.size)
    obtain ⟨ec, hc, rc⟩ := addAnd_sound eb.valid (Nat.le_trans ha eb.size) hb
    refine ⟨(ea.trans eb).trans ec, hc, fun x => ?_⟩
    apply (rc x).trans
    simp only [read_agree (eb.keep x) _ ha, ra, rb, b.stable ea x ok.2, Bit.eval]

def Bit.disj (a b : Bit) : Bit := .neg (.conj (.neg a) (.neg b))
def Bit.xor (a b : Bit) : Bit := .disj (.conj a (.neg b)) (.conj (.neg a) b)
def Bit.mux (c a b : Bit) : Bit := .disj (.conj c a) (.conj (.neg c) b)

@[simp] theorem disj_eval (v : Values) (a b : Bit) :
    (a.disj b).eval v = (a.eval v || b.eval v) := by
  simp [Bit.disj, Bit.eval]

@[simp] theorem xor_eval (v : Values) (a b : Bit) :
    (a.xor b).eval v = (a.eval v ^^ b.eval v) := by
  simp only [Bit.xor, disj_eval, Bit.eval]
  cases a.eval v <;> cases b.eval v <;> rfl

@[simp] theorem mux_eval (v : Values) (c a b : Bit) :
    (c.mux a b).eval v = (if c.eval v then a.eval v else b.eval v) := by
  simp only [Bit.mux, disj_eval, Bit.eval]
  cases c.eval v <;> simp

/-- Little-endian slices. As in add_eq, missing high bits are false. -/
def bitAt (xs : List Bit) (i : Nat) := xs[i]?.getD (.wire zero)

def eqLoop (a b : List Bit) : Nat → Bit
  | 0 => .wire zero.flip
  | i + 1 => .conj (eqLoop a b i) (.neg ((bitAt a i).xor (bitAt b i)))

def equalBits (a b : List Bit) := eqLoop a b (max a.length b.length)

theorem eqLoop_sound (a b : List Bit) (v : Values) (n : Nat) :
    (eqLoop a b n).eval v = true ↔ ∀ i < n, (bitAt a i).eval v = (bitAt b i).eval v := by
  induction n with
  | zero => simp [eqLoop, Bit.eval, zero, Lit.read, Lit.flip]
  | succ n ih =>
    simp only [eqLoop, Bit.eval, Bool.and_eq_true, ih, xor_eval]
    rw [Nat.forall_lt_succ_right]
    cases (bitAt a n).eval v <;> cases (bitAt b n).eval v <;> simp

theorem equalBits_sound (a b : List Bit) (v : Values) :
    (equalBits a b).eval v = true ↔ ∀ i, (bitAt a i).eval v = (bitAt b i).eval v := by
  rw [equalBits, eqLoop_sound]
  refine ⟨fun h i => ?_, fun h i _ => h i⟩
  by_cases hi : i < max a.length b.length
  · exact h i hi
  simp [bitAt, List.getElem?_eq_none (show a.length ≤ i by omega),
    List.getElem?_eq_none (show b.length ≤ i by omega)]

end Fission.Solver.AIG
