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
  deriving DecidableEq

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

/-- The operands of the gate at one-based index `i`. -/
def kids (i : Nat) : Graph → Option (Lit × Lit)
  | [] => none
  | t :: g =>
    if i = g.length + 1 then
      match t with
      | .input => none
      | .gate a b => some (a, b)
    else kids i g

theorem kids_sound {g : Graph} {i : Nat} {c d : Lit} (vg : Valid g)
    (hit : kids i g = some (c, d)) :
    (0 < c.idx ∧ c.idx ≤ g.length) ∧ (0 < d.idx ∧ d.idx ≤ g.length) ∧ i ≤ g.length ∧
      ∀ x, Lit.read (run x g) ⟨i, false⟩ = (c.read (run x g) && d.read (run x g)) := by
  induction g with
  | nil => simp [kids] at hit
  | cons t g ih =>
    obtain ⟨valid, ok⟩ := vg
    simp only [kids] at hit
    split at hit
    · rename_i hi
      subst i
      cases t with
      | input => simp at hit
      | gate a b =>
        simp only [Option.some.injEq, Prod.mk.injEq] at hit
        obtain ⟨rfl, rfl⟩ := hit
        obtain ⟨pa, ha, pb, hb⟩ := ok
        refine ⟨⟨pa, Nat.le_succ_of_le ha⟩, ⟨pb, Nat.le_succ_of_le hb⟩, Nat.le_refl _, fun x => ?_⟩
        rw [gate_read, read_agree (older x _ g) a ha, read_agree (older x _ g) b hb]
    · obtain ⟨⟨pc, hc⟩, ⟨pd, hd⟩, bound, eq⟩ := ih valid hit
      refine ⟨⟨pc, Nat.le_succ_of_le hc⟩, ⟨pd, Nat.le_succ_of_le hd⟩, Nat.le_succ_of_le bound,
        fun x => ?_⟩
      rw [read_agree (older x t g) ⟨i, false⟩ bound, read_agree (older x t g) c hc,
          read_agree (older x t g) d hd, eq]

/-- A local rewrite reuses a literal or interns one replacement pair. -/
inductive Local where
  | reuse (r : Lit)
  | pair (a b : Lit)

/-- Compare `a` with one operand `m` of the gate read by `b`. `o` is the other. -/
def absorb (a b m o : Lit) : Option Local :=
  if a = m then some (if b.inv then .pair a o.flip else .reuse b)
  else if a = m.flip then some (.reuse (if b.inv then a else zero))
  else none

/-- One level of absorption and restriction, without recursion into the operands. -/
def restrict (g : Graph) (a b : Lit) : Option Local :=
  match kids b.idx g with
  | none => none
  | some (l, r) => (absorb a b l r).or (absorb a b r l)

/-- Bounded, with the value of `a && b`. A new pair has no constant operand. -/
def Local.ok (g : Graph) (a b : Lit) : Local → Prop
  | .reuse r => r.idx ≤ g.length ∧
      ∀ x, r.read (run x g) = (a.read (run x g) && b.read (run x g))
  | .pair p q => (0 < p.idx ∧ p.idx ≤ g.length) ∧ (0 < q.idx ∧ q.idx ≤ g.length) ∧
      ∀ x, (p.read (run x g) && q.read (run x g)) = (a.read (run x g) && b.read (run x g))

theorem read_sign (v : Values) (b : Lit) : b.read v = (Lit.read v ⟨b.idx, false⟩ ^^ b.inv) := by
  simp [Lit.read]

theorem absorb_sound {g : Graph} {a b m o : Lit} {r : Local}
    (ha : 0 < a.idx ∧ a.idx ≤ g.length) (hb : b.idx ≤ g.length)
    (ho : 0 < o.idx ∧ o.idx ≤ g.length)
    (eq : ∀ x, Lit.read (run x g) ⟨b.idx, false⟩ = (m.read (run x g) && o.read (run x g)))
    (hit : absorb a b m o = some r) : r.ok g a b := by
  unfold absorb at hit
  split at hit
  · subst a
    injection hit with hit
    subst r
    cases hi : b.inv
    · refine ⟨hb, fun x => ?_⟩
      rw [read_sign _ b, eq, hi]
      cases m.read (run x g) <;> simp
    · refine ⟨ha, ho, fun x => ?_⟩
      rw [read_sign _ b, eq, hi, flip_read]
      cases m.read (run x g) <;> simp
  split at hit
  · subst a
    injection hit with hit
    subst r
    cases hi : b.inv
    · refine ⟨by simp [zero], fun x => ?_⟩
      rw [read_sign _ b, eq, hi, flip_read]
      cases m.read (run x g) <;> simp [zero, Lit.read]
    · refine ⟨ha.2, fun x => ?_⟩
      rw [read_sign _ b, eq, hi]
      simp only [ite_true, flip_read]
      cases m.read (run x g) <;> simp
  · cases hit

theorem restrict_sound {g : Graph} (vg : Valid g) {a b : Lit} {r : Local}
    (ha : 0 < a.idx ∧ a.idx ≤ g.length) (hit : restrict g a b = some r) : r.ok g a b := by
  unfold restrict at hit
  split at hit
  · cases hit
  · rename_i c d found
    obtain ⟨hc, hd, hb, eq⟩ := kids_sound vg found
    rcases Option.or_eq_some_iff.mp hit with h | ⟨_, h⟩
    · exact absorb_sound ha hb hd eq h
    · exact absorb_sound ha hb hc (fun x => (eq x).trans (Bool.and_comm _ _)) h

theorem Local.ok_comm {g : Graph} {a b : Lit} {r : Local} (h : r.ok g b a) : r.ok g a b := by
  cases r with
  | reuse r => exact ⟨h.1, fun x => (h.2 x).trans (Bool.and_comm _ _)⟩
  | pair p q => exact ⟨h.1, h.2.1, fun x => (h.2.2 x).trans (Bool.and_comm _ _)⟩

/-- Reuse or append one gate, with no local rewrite. -/
def intern (g : Graph) (a b : Lit) : Graph × Lit :=
  match lookup a b g with
  | some i => (g, ⟨i, false⟩)
  | none => (.gate a b :: g, ⟨g.length + 1, false⟩)

/-- Constants and equal or opposite operands fold first. An exact structural
match wins over a local rewrite, and a rewritten pair is not rewritten again. -/
def addAnd (g : Graph) (a b : Lit) : Graph × Lit :=
  if a.idx = 0 then (g, if a.inv then b else zero)
  else if b.idx = 0 then (g, if b.inv then a else zero)
  else if a = b then (g, a)
  else if a = b.flip then (g, zero)
  else match lookup a b g with
    | some i => (g, ⟨i, false⟩)
    | none =>
      match (restrict g a b).or (restrict g b a) with
      | some (.reuse r) => (g, r)
      | some (.pair p q) => intern g p q
      | none => intern g a b

def Builds (g : Graph) (p : Graph × Lit) (f : Values → Bool) : Prop :=
  Extends g p.1 ∧ p.2.idx ≤ p.1.length ∧ ∀ x, p.2.read (run x p.1) = f x

theorem intern_sound {g : Graph} (vg : Valid g) {a b : Lit}
    (ha : 0 < a.idx ∧ a.idx ≤ g.length) (hb : 0 < b.idx ∧ b.idx ≤ g.length) :
    Builds g (intern g a b) (fun x => a.read (run x g) && b.read (run x g)) := by
  unfold intern
  split
  · rename_i i hit
    obtain ⟨_, _, bound, eq⟩ := lookup_sound vg hit
    exact ⟨Extends.refl vg, bound, eq⟩
  · exact ⟨⟨⟨vg, ⟨ha.1, ha.2, hb.1, hb.2⟩⟩, Nat.le_succ _, fun x => older x _ _⟩,
      Nat.le_refl _, gate_read g a b⟩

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
  have pa : 0 < a.idx ∧ a.idx ≤ g.length := ⟨by omega, ha⟩
  have pb : 0 < b.idx ∧ b.idx ≤ g.length := ⟨by omega, hb⟩
  split
  · rename_i i hit
    obtain ⟨_, _, bound, eq⟩ := lookup_sound vg hit
    exact ⟨Extends.refl vg, bound, eq⟩
  have sound {r : Local} (h : (restrict g a b).or (restrict g b a) = some r) : r.ok g a b := by
    rcases Option.or_eq_some_iff.mp h with h | ⟨_, h⟩
    · exact restrict_sound vg pa h
    · exact Local.ok_comm (restrict_sound vg pb h)
  split
  · rename_i r h
    exact ⟨Extends.refl vg, sound h⟩
  · rename_i p q h
    obtain ⟨hp, hq, eq⟩ := sound h
    obtain ⟨ext, bound, value⟩ := intern_sound vg hp hq
    exact ⟨ext, bound, fun x => (value x).trans (eq x)⟩
  · exact intern_sound vg pa pb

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

def Lit.plain (a : Lit) : Lit := ⟨a.idx, false⟩

/-- add_xor drops both input phases, orders the wires and restores the parity. -/
def xorForm (a b : Lit) : Bit :=
  let core := if a.idx ≤ b.idx then Bit.xor (.wire a.plain) (.wire b.plain)
    else Bit.xor (.wire b.plain) (.wire a.plain)
  if a.inv ^^ b.inv then .neg core else core

theorem xorForm_eval (v : Values) (a b : Lit) :
    (xorForm a b).eval v = (a.read v ^^ b.read v) := by
  rw [read_sign v a, read_sign v b]
  unfold xorForm
  split <;> split <;> rename_i h <;>
    simp only [Bit.eval, xor_eval, Lit.plain] <;>
    cases Lit.read v ⟨a.idx, false⟩ <;> cases Lit.read v ⟨b.idx, false⟩ <;>
    cases ha : a.inv <;> cases hb : b.inv <;> simp_all

/-- The mux after constant selectors and arms are gone. A complemented selector
swaps the arms. A complemented then-arm moves to the output. -/
def muxCore (c t e : Lit) : Bit :=
  let arms := if c.inv then (e, t) else (t, e)
  if arms.1.inv then .neg (.mux (.wire c.plain) (.wire arms.1.flip) (.wire arms.2.flip))
  else .mux (.wire c.plain) (.wire arms.1) (.wire arms.2)

theorem muxCore_eval (v : Values) (c t e : Lit) :
    (muxCore c t e).eval v = (if c.read v then t.read v else e.read v) := by
  rw [read_sign v c]
  unfold muxCore
  cases c.inv <;> simp only [Bool.false_eq_true, ite_true, ite_false] <;> split <;>
    simp only [Bit.eval, mux_eval, Lit.plain, flip_read] <;>
    by_cases h : Lit.read v ⟨c.idx, false⟩ = true <;> simp [h]

/-- The case order of add_ite. A constant arm needs at most one gate. -/
def muxForm (c t e : Lit) : Bit :=
  if c = zero.flip ∨ t = e then .wire t
  else if c = zero then .wire e
  else if t = zero then .conj (.wire c.flip) (.wire e)
  else if t = zero.flip then .disj (.wire c) (.wire e)
  else if e = zero then .conj (.wire c) (.wire t)
  else if e = zero.flip then .disj (.wire c.flip) (.wire t)
  else muxCore c t e

theorem zero_read (v : Values) : zero.read v = false := by simp [zero, Lit.read]

theorem muxForm_eval (v : Values) (c t e : Lit) :
    (muxForm c t e).eval v = (if c.read v then t.read v else e.read v) := by
  unfold muxForm
  split
  · rename_i h
    rcases h with h | h <;> subst h <;> simp [Bit.eval, zero_read]
  split
  · subst c; simp [Bit.eval, zero_read]
  split
  · subst t; cases h : c.read v <;> simp [Bit.eval, zero_read, h]
  split
  · subst t; cases h : c.read v <;> simp [Bit.eval, zero_read, h]
  split
  · subst e; cases h : c.read v <;> simp [Bit.eval, zero_read, h]
  split
  · subst e; cases h : c.read v <;> simp [Bit.eval, zero_read, h]
  · exact muxCore_eval v c t e

def addXor (g : Graph) (a b : Lit) : Graph × Lit := blast g (xorForm a b)
def addIte (g : Graph) (c t e : Lit) : Graph × Lit := blast g (muxForm c t e)

theorem addXor_sound {g : Graph} (vg : Valid g) {a b : Lit}
    (ha : a.idx ≤ g.length) (hb : b.idx ≤ g.length) :
    Builds g (addXor g a b) (fun x => a.read (run x g) ^^ b.read (run x g)) := by
  have ok : (xorForm a b).bound ≤ g.length := by
    unfold xorForm
    split <;> split <;> simp [Bit.xor, Bit.disj, Bit.bound, Lit.plain] <;> omega
  obtain ⟨ext, bound, eq⟩ := blast_sound vg _ ok
  exact ⟨ext, bound, fun x => (eq x).trans (xorForm_eval _ a b)⟩

theorem addIte_sound {g : Graph} (vg : Valid g) {c t e : Lit}
    (hc : c.idx ≤ g.length) (ht : t.idx ≤ g.length) (he : e.idx ≤ g.length) :
    Builds g (addIte g c t e)
      (fun x => if c.read (run x g) then t.read (run x g) else e.read (run x g)) := by
  have ok : (muxForm c t e).bound ≤ g.length := by
    have core : (muxCore c t e).bound ≤ g.length := by
      unfold muxCore
      cases c.inv <;> simp only [Bool.false_eq_true, ite_true, ite_false] <;> split <;>
        simp [Bit.mux, Bit.disj, Bit.bound, Lit.plain, Lit.flip] <;> omega
    unfold muxForm
    repeat' split
    all_goals first
      | exact core
      | simp [Bit.disj, Bit.bound, Lit.flip] <;> omega
  obtain ⟨ext, bound, eq⟩ := blast_sound vg _ ok
  exact ⟨ext, bound, fun x => (eq x).trans (muxForm_eval _ c t e)⟩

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
